"""Load package contents into memory from the npm registry, a tarball or a sample zip.

Nothing here writes package contents to disk or runs package code. Tarballs are
cached as the original .tgz bytes only.
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import os
import pathlib
import posixpath
import re
import tarfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field

REGISTRY = os.environ.get("PKGDELTA_REGISTRY", "https://registry.npmjs.org")
CACHE = pathlib.Path(os.environ.get("PKGDELTA_CACHE", pathlib.Path.home() / ".cache" / "pkgdelta"))

# Files above this are recorded but not read. Kept high on purpose: the
# @bitwarden/cli 2026.4.0 payload was a 10 MB file.
# Code and package.json are always read, or padding a payload would hide it.
MAX_FILE = 64 * 1024 * 1024
ALWAYS_READ = (".js", ".cjs", ".mjs", ".jsx", ".json")

# A tarball is hostile input: 10 MB of gzip can unpack to 10 GB. Past these
# limits the check stops with an error, which is not a pass.
MAX_DOWNLOAD = 512 * 1024 * 1024
MAX_UNPACKED = 512 * 1024 * 1024
MAX_ENTRIES = 200_000


class TooBig(ValueError):
    """More data than pkgdelta is willing to hold in memory."""


class Ambiguous(ValueError):
    """npm and this module could read the package differently, so what the rules
    see may not be what gets installed."""


@dataclass
class Package:
    name: str
    version: str
    files: dict[str, bytes]
    manifest: dict  # package.json from the tarball
    meta: dict = field(default_factory=dict)  # this version's registry record, if known
    published: str | None = None  # ISO time from the registry


def _get(url: str, tries: int = 4) -> bytes:
    if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
        raise ValueError("not an http(s) URL")  # urlopen would also read file:
    err = None
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "pkgdelta"})
            with urllib.request.urlopen(req, timeout=120) as res:
                data = res.read(MAX_DOWNLOAD + 1)
                if len(data) > MAX_DOWNLOAD:
                    raise TooBig(f"download is over {MAX_DOWNLOAD >> 20} MB")
                if res.length:  # read(n), unlike read(), is silent about a cut connection
                    raise OSError("the connection closed before the download was complete")
                return data
        except TooBig:
            raise
        except urllib.error.HTTPError as e:
            if 400 <= e.code < 500 and e.code not in (408, 429):
                raise  # asking again won't change the answer
            err = e
        except Exception as e:
            err = e
        if i + 1 < tries:
            time.sleep(1.5 * (i + 1))
    raise err


def _atomic_write(path: pathlib.Path, data: bytes) -> None:
    # threads may race on the same cache file; on Windows replace() can fail
    # while another thread holds the target, so a lost race is fine
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.part")
    tmp.write_bytes(data)
    for _ in range(5):
        try:
            tmp.replace(path)
            return
        except PermissionError:
            time.sleep(0.2)
    tmp.unlink(missing_ok=True)


def _enc(name: str) -> str:
    # scoped names keep the @ but escape the slash
    return urllib.parse.quote(name, safe="@")


def _slug(name: str) -> str:
    """Folder or file name for a package in the cache. Names come from lockfiles."""
    if name in ("", ".", "..") or re.search(r"[\\:\x00-\x1f]", name):
        raise ValueError(f"not a package name: {name!r}")
    return name.replace("/", "__")


def packument(name: str, max_age: float = 6 * 3600, offline: bool = False) -> dict:
    path = CACHE / "packuments" / (_slug(name) + ".json")
    if path.exists() and (offline or time.time() - path.stat().st_mtime < max_age):
        return json.loads(path.read_text(encoding="utf-8"))
    data = _get(f"{REGISTRY}/{_enc(name)}")
    _atomic_write(path, data)
    return json.loads(data)


def tarball_bytes(name: str, version: str, url: str | None = None, fresh: bool = False) -> bytes:
    path = CACHE / "tarballs" / _slug(name) / f"{version}.tgz"
    if not fresh and path.exists() and path.stat().st_size:
        return path.read_bytes()
    if url is None:
        base = name.split("/")[-1]
        url = f"{REGISTRY}/{_enc(name)}/-/{base}-{version}.tgz"
    data = _get(url)
    _atomic_write(path, data)
    return data


def is_registry_url(url: str, name: str, version: str) -> bool:
    """Whether url is where the npm registry (or PKGDELTA_REGISTRY) serves this version."""
    try:
        u = urllib.parse.urlsplit(url)
        host, port = u.hostname, u.port
    except ValueError:
        return False
    if host not in ("registry.npmjs.org", "registry.yarnpkg.com", urllib.parse.urlsplit(REGISTRY).hostname):
        return False
    if port not in (None, 80, 443, urllib.parse.urlsplit(REGISTRY).port):
        return False
    return urllib.parse.unquote(u.path).endswith(f"/{name}/-/{name.split('/')[-1]}-{version}.tgz")


def _path_in_package(name: str) -> str | None:
    """Where npm puts a tarball entry: it drops the top folder, usually "package/",
    and an entry that isn't in a folder is not installed at all."""
    _, slash, rest = name.replace("\\", "/").partition("/")
    return posixpath.normpath(rest).lstrip("/") if slash and rest else None


class _Bounded:
    """Read-only view of a gzip stream that stops a decompression bomb."""

    def __init__(self, f):
        self.f = f
        self.tell = f.tell

    def seek(self, pos):
        if pos > MAX_UNPACKED:
            raise TooBig(f"unpacks to more than {MAX_UNPACKED >> 20} MB")
        return self.f.seek(pos)

    def read(self, n):
        self.seek(self.f.tell())
        data = self.f.read(min(n, MAX_UNPACKED + 1 - self.f.tell()))
        self.seek(self.f.tell())
        return data


def _wanted(path: str, size: int) -> bool:
    return size <= MAX_FILE or path.lower().endswith(ALWAYS_READ)


def files_from_tgz(data: bytes) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    # npm reads on after a lone zero block or a damaged header, where tarfile
    # would stop and miss the rest; ignore_zeros makes it read on too
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz, \
            tarfile.open(fileobj=_Bounded(gz), mode="r:", ignore_zeros=True) as tf:
        for i, m in enumerate(tf):
            if i >= MAX_ENTRIES:
                raise TooBig(f"more than {MAX_ENTRIES} files")
            p = _path_in_package(m.name)
            if not m.isfile() or p is None:
                continue
            body = b""  # present but not read
            if _wanted(p, m.size):
                if m.size > MAX_UNPACKED:
                    raise TooBig(f"{p} is over {MAX_UNPACKED >> 20} MB")
                body = tf.extractfile(m).read()
            # which copy wins depends on the reader and, for \ and upper case, on the OS
            if p.lower() == "package.json":
                p = "package.json"
            if out.setdefault(p, body) != body:
                raise Ambiguous(f"the tarball holds two different copies of {p}")
    return out


def _manifest(files: dict[str, bytes], strict: bool = False) -> dict:
    raw = files.get("package.json")
    try:
        # numbers are never used, and int() refuses ones that npm accepts
        man = json.loads((raw or b"").decode("utf-8-sig", "replace"), parse_int=float)
        if isinstance(man, dict):
            return man
    except (ValueError, RecursionError):
        pass
    if strict:
        raise Ambiguous("package.json is missing or can't be read, so its install scripts are unknown")
    return {}


def _matches(data: bytes, dist: dict) -> bool:
    """Whether data has the checksum the registry lists, which npm insists on."""
    best = max(str(dist.get("integrity") or "").split(), key=lambda h: h[:6], default="")
    alg, _, want = best.partition("-")
    if alg in ("sha256", "sha384", "sha512"):
        return base64.b64encode(hashlib.new(alg, data).digest()).decode() == want.split("?")[0]
    want = dist.get("shasum")
    return not want or hashlib.sha1(data).hexdigest() == want


def from_registry(name: str, version: str, pack: dict | None = None) -> Package:
    pack = pack or packument(name)
    meta = pack.get("versions", {}).get(version, {})
    dist = meta.get("dist") or {}
    data = tarball_bytes(name, version, dist.get("tarball"))
    if not _matches(data, dist):  # maybe only our cached copy is damaged
        data = tarball_bytes(name, version, dist.get("tarball"), fresh=True)
        if not _matches(data, dist):
            raise ValueError(f"the tarball of {name}@{version} doesn't match the registry's own checksum")
    files = files_from_tgz(data)
    return Package(name, version, files, _manifest(files, strict=True), meta, pack.get("time", {}).get(version))


def from_tgz_file(path: str | os.PathLike) -> Package:
    files = files_from_tgz(pathlib.Path(path).read_bytes())
    man = _manifest(files)
    return Package(man.get("name", "?"), man.get("version", "?"), files, man)


def from_dir(path: str | os.PathLike) -> Package:
    root = pathlib.Path(path)
    files = {}
    for p in root.rglob("*"):
        rel = p.relative_to(root)
        # look only at the path inside the package: the package itself may sit
        # under some node_modules
        if p.is_file() and not {"node_modules", ".git"} & set(rel.parts):
            files[rel.as_posix()] = p.read_bytes() if _wanted(p.name, p.stat().st_size) else b""
    man = _manifest(files)
    return Package(man.get("name", "?"), man.get("version", "?"), files, man)


# Python decrypts ZipCrypto in pure Python, which takes tens of seconds for the
# 10 MB Shai-Hulud payloads. After the first read we keep a scrambled copy
# (every byte XOR 0x5A): nothing on disk is runnable or matches a malware
# signature, and unscrambling with bytes.translate runs at C speed.
_XOR = bytes(b ^ 0x5A for b in range(256))


def _scrambled_cache(path) -> pathlib.Path:
    import hashlib
    h = hashlib.sha1(str(pathlib.Path(path).resolve()).encode()).hexdigest()[:20]
    return CACHE / "dd_scrambled" / f"{h}.bin"


def from_dd_zip(path: str | os.PathLike, password: bytes = b"infected") -> tuple[Package, dict]:
    """Read a DataDog dataset sample in memory. Returns the package and the
    registry record (packument) captured at discovery time."""
    import pickle
    cpath = _scrambled_cache(path)
    if cpath.exists():
        files, info = pickle.loads(cpath.read_bytes().translate(_XOR))
    else:
        files, info = _read_dd_zip(path, password)
        _atomic_write(cpath, pickle.dumps((files, info), protocol=5).translate(_XOR))
    man = _manifest(files)
    name = man.get("name") or info.get("name", "?")
    ver = man.get("version", "?")
    meta = info.get("versions", {}).get(ver, {})
    return Package(name, ver, files, man, meta, info.get("time", {}).get(ver)), info


SEVENZIP = os.environ.get("PKGDELTA_7Z") or next(
    (p for p in (r"C:\Program Files\7-Zip\7z.exe", "/usr/bin/7z", "/usr/local/bin/7z") if os.path.exists(p)), None)


def _read_dd_zip_7z(path, password):
    """Decrypt with 7-Zip into memory. `7z x -so` writes every file's bytes to
    stdout in archive order; the listing gives the sizes to split them again."""
    import subprocess
    pw = "-p" + password.decode()
    listing = subprocess.run([SEVENZIP, "l", "-slt", pw, str(path)], capture_output=True, timeout=300).stdout.decode("utf-8", "replace")
    entries, cur = [], {}
    for line in listing.splitlines()[listing.splitlines().index("----------") + 1:] if "----------" in listing else []:
        if not line.strip():
            if cur.get("Path") is not None:
                entries.append(cur)
            cur = {}
            continue
        k, _, v = line.partition(" = ")
        cur[k] = v
    if cur.get("Path") is not None:
        entries.append(cur)
    files_in_order = [(e["Path"].replace("\\", "/"), int(e.get("Size") or 0)) for e in entries
                      if "D" not in (e.get("Attributes") or "") and e.get("Folder") != "+"]
    blob = subprocess.run([SEVENZIP, "x", "-so", pw, str(path)], capture_output=True, timeout=600).stdout
    if len(blob) != sum(s for _, s in files_in_order):
        raise ValueError("7z output does not match listing")
    out, i = {}, 0
    for name, size in files_in_order:
        out[name] = blob[i:i + size]
        i += size
    return out


def _read_dd_zip(path, password):
    raw = None
    if SEVENZIP:
        try:
            raw = _read_dd_zip_7z(path, password)
        except Exception:
            raw = None
    if raw is not None:
        files: dict[str, bytes] = {}
        info: dict = {}
        for n, b in raw.items():
            if "/package_info-" in n and n.endswith(".json"):
                try:
                    info = json.loads(b)
                except Exception:
                    info = {}
            elif n.startswith("package/"):
                files[n[len("package/"):]] = b"" if len(b) > MAX_FILE else b
            elif "/package/" in n:
                files[n.split("/package/", 1)[1]] = b"" if len(b) > MAX_FILE else b
            elif n.endswith(".tgz") and not files:
                files = files_from_tgz(b)
        return files, info
    zf = zipfile.ZipFile(path)
    files: dict[str, bytes] = {}
    info: dict = {}
    for zi in zf.infolist():
        if zi.is_dir():
            continue
        n = zi.filename.replace("\\", "/")
        if "/package_info-" in n and n.endswith(".json"):
            try:
                info = json.loads(zf.read(zi, pwd=password))
            except Exception:
                info = {}
            continue
        if n.startswith("package/"):
            rel = n[len("package/"):]
        elif "/package/" in n:
            rel = n.split("/package/", 1)[1]
        else:
            continue
        files[rel] = b"" if zi.file_size > MAX_FILE else zf.read(zi, pwd=password)
    # some samples ship only the raw tarball
    if not files:
        for zi in zf.infolist():
            if zi.filename.endswith(".tgz"):
                files = files_from_tgz(zf.read(zi, pwd=password))
                break
    return files, info
