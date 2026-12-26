"""Read resolved (name, version) pairs from npm, pnpm and yarn lockfiles."""
from __future__ import annotations

import base64
import json
import pathlib
import re
from dataclasses import dataclass

from . import semver


class LockfileError(ValueError):
    """The file is not a lockfile this module can read."""


@dataclass(frozen=True)
class Pin:
    """Where a lockfile entry says its tarball comes from, and its checksums."""
    hashes: frozenset[str]  # "sha512-<base64>", all of them: npm accepts any one
    url: str | None = None

    @property
    def content(self):
        # a different mirror with the same checksum is the same package
        return self.hashes or self.url


class Lock:
    """What a lockfile installs: registry packages, and everything else."""

    def __init__(self) -> None:
        self.packages: set[tuple[str, str]] = set()
        self.pins: dict[tuple[str, str], set[Pin]] = {}
        self.outside: set[str] = set()  # git, URL and tarball entries, which are not checked

    def add(self, name: str, version: str, integrity=None, url=None, expect_pin=False) -> None:
        if not semver.parse(version):
            self.outside.add(f"{name}@{version}")
            return
        self.packages.add((name, version))
        hashes = set(integrity.split()) if isinstance(integrity, str) else set()
        url = url if isinstance(url, str) and url else None
        m = re.search(r"#([0-9a-f]{40})$", url or "")  # yarn 1 puts the sha1 here
        if m:
            hashes.add("sha1-" + base64.b64encode(bytes.fromhex(m.group(1))).decode())
        if hashes or url or expect_pin:
            self.pins.setdefault((name, version), set()).add(Pin(frozenset(hashes), url))


def _split_alias(spec: str) -> tuple[str, str] | None:
    """`npm:real-name@1.2.3` -> (real-name, 1.2.3). The alias is only a folder
    name; the package that gets installed is the one after `npm:`."""
    if not spec.startswith("npm:"):
        return None
    spec = spec[4:]
    at = spec.rfind("@")
    return (spec[:at], spec[at + 1:]) if at > 0 else (spec, "")


def _asked_for_by_url(pkgs: dict) -> set[str]:
    """Names that some package.json in the tree asks for by git or URL."""
    out = set()
    for meta in pkgs.values():
        for kind in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            specs = meta.get(kind) if isinstance(meta, dict) else None
            for name, spec in (specs if isinstance(specs, dict) else {}).items():
                if not str(spec).startswith("npm:") and re.search(r"[:/]", str(spec)):
                    out.add(name)
    return out


def _npm(text: str) -> Lock:
    try:
        data = json.loads(text)
    except ValueError as e:
        raise LockfileError(f"not valid JSON ({e})") from None
    lock = Lock()
    pkgs = data.get("packages") if isinstance(data, dict) else None
    if isinstance(pkgs, dict):  # lockfile v2/v3
        by_url = _asked_for_by_url(pkgs)
        for path, meta in pkgs.items():
            # paths outside node_modules are the project itself and its workspaces
            if "node_modules/" not in path or not isinstance(meta, dict) or meta.get("link"):
                continue
            ver = meta.get("version")
            folder = path.split("node_modules/")[-1]
            name = meta.get("name") or folder
            res = meta.get("resolved") or ""
            if res.startswith("file:"):
                continue
            if res and (folder in by_url or not ver):
                lock.outside.add(f"{name}@{res}")
            elif ver:
                # nobody asked for a URL here, so an odd one has to prove itself
                lock.add(name, ver, meta.get("integrity"), res)
        return lock

    deps = data.get("dependencies") if isinstance(data, dict) else None
    # package.json has `dependencies` too, but maps names to ranges, not records
    if not isinstance(data, dict) or not ("lockfileVersion" in data or (deps and all(isinstance(m, dict) for m in deps.values()))):
        raise LockfileError("no locked packages in it; is this a package.json?")

    def walk(deps):  # lockfile v1
        for name, meta in (deps or {}).items():
            if isinstance(meta, dict) and meta.get("version"):
                ver = str(meta["version"])
                if not ver.startswith("file:"):
                    lock.add(*(_split_alias(ver) or (name, ver)), meta.get("integrity"), meta.get("resolved"))
                walk(meta.get("dependencies"))
    walk(deps)
    return lock


# `_` and `(` start pnpm's peer-dependency suffix: /foo/1.0.0_react@17.0.2, foo@1.0.0(react@17.0.2)
_PNPM_KEY = re.compile(r"^/?((?:@[^/@\s]+/)?[^@\s/]+)[@/](\d[^()\s:_/]*)(?:[(_/].*)?$")


_TRAILING_COMMA = re.compile(r'("(?:[^"\\]|\\.)*(?:"|\\?\Z))|,(?=\s*[}\]])', re.S)


def _loads_relaxed(text: str):
    """JSON with trailing commas, as pnpm writes it."""
    return json.loads(_TRAILING_COMMA.sub(lambda m: m.group(1) or "", text))


def _is_pnpm_json(data) -> bool:
    return isinstance(data, dict) and "lockfileVersion" in data and ("projects" in data or "importers" in data)


def _pnpm(text: str) -> Lock:
    """pnpm-lock.yaml. pnpm 11+ may put its own dependencies in a first document
    and the project's in a second one, which pnpm 12 writes as JSON."""
    lock = Lock()
    for doc in re.split(r"^---[ \t]*$", text, flags=re.M):
        if not doc.strip():
            continue
        if doc.lstrip().startswith("{"):
            try:
                data = _loads_relaxed(doc)
            except ValueError as e:
                raise LockfileError(f"not valid JSON ({e})") from None
            if not _is_pnpm_json(data):
                raise LockfileError("unknown pnpm lockfile layout")
            entries = []
            for key, meta in (data.get("packages") or {}).items():
                meta = meta if isinstance(meta, dict) else {}
                res = meta.get("resolution") if isinstance(meta.get("resolution"), dict) else {}
                entries.append((key, meta.get("integrity") or res.get("integrity"), meta.get("tarball") or res.get("tarball")))
            entries += [(key, "", None) for key in data.get("snapshots") or {}]
        elif re.search(r"^lockfileVersion:", doc, re.M):
            entries = _pnpm_yaml_entries(doc)
        else:
            raise LockfileError("unknown pnpm lockfile layout")
        for key, integrity, tarball in entries:
            k = _PNPM_KEY.match(key)
            if k:
                # pnpm records a checksum for every package, so none is suspicious
                lock.add(k.group(1), k.group(2), integrity, tarball, expect_pin=integrity is None)
            elif "@file:" not in key and not key.startswith("file:"):
                lock.outside.add(key.split("(")[0])
    return lock


_PNPM_FIELD = re.compile(r"""(?:^\s{4,}|[{,]\s*)['"]?(integrity|tarball)['"]?\s*:\s*(?:'([^']*)'|"([^"]*)"|([^,}'"]+))""")


def _pnpm_yaml_entries(doc: str) -> list[tuple[str, str | None, str | None]]:
    """(key, integrity, tarball URL) for every package. integrity is None when
    a package has none, and "" in `snapshots`, which never lists it."""
    entries, section = [], None
    for line in doc.splitlines():
        if line and not line[0].isspace():
            section = line.rstrip().rstrip(":")
        elif section in ("packages", "snapshots"):
            m = re.match(r"^  (\S.*?):(?:\s+\{.*\})?\s*$", line)
            if m:
                entries.append((m.group(1).strip("'\""), None if section == "packages" else "", None))
                continue
            # `resolution: {integrity: x, tarball: y}`, on one line or spread out
            for field, *quoted in _PNPM_FIELD.findall(line):
                value = next((v for v in quoted if v), "").strip()
                if entries and re.match(r"^\s{4}resolution:|^\s{6}['\"]?(?:integrity|tarball)\b", line):
                    key, integrity, tarball = entries[-1]
                    entries[-1] = (key, value, tarball) if field == "integrity" else (key, integrity, value)
    if not entries and re.search(r"^packages:[ \t]*$", doc, re.M):
        raise LockfileError("unknown pnpm lockfile layout")
    return entries


def _yarn(text: str) -> Lock:
    lock = Lock()
    berry = re.search(r"^__metadata:", text, re.M) is not None
    entry = None  # (name, spec) of the current block
    found = None  # yarn 1: [name, version, integrity, resolved] of the current block

    def flush():
        if found:
            lock.add(*found)

    for line in text.splitlines():
        if line and not line[0].isspace() and not line.startswith("#"):
            key = line.strip().rstrip(":").split(",")[0].strip().strip('"')
            at = key.find("@", 1)
            entry = (key[:at], key[at + 1:]) if at > 0 else None
            flush()
            found = None
            continue
        m = not berry and re.match(r'^\s+"?(resolved|integrity)"?\s+"?([^"]+)"?$', line.rstrip())
        if m and found:
            found[3 if m.group(1) == "resolved" else 2] = m.group(2)
            continue
        if entry is None:
            continue
        if berry:
            # `resolution` names what was installed, whatever the entry is called
            m = re.match(r'^\s+resolution:\s+"?((?:@[^/@\s]+/)?[^@\s]+)@([^"\s]+)"?', line)
            if m:
                name, ref = m.groups()
                if ref.startswith("npm:"):
                    lock.add(name, ref[4:].split("::")[0])
                elif not ref.startswith(("workspace:", "patch:", "link:", "portal:", "file:")):
                    lock.outside.add(f"{name}@{ref}")
                entry = None
            continue
        m = re.match(r'^\s+"?version"?\s+"?([^"\s]+)"?', line)
        if m:
            name, spec = entry
            alias = _split_alias(spec)
            if alias:
                found = [alias[0], m.group(1), None, None]
            elif ":" in spec or "/" in spec:  # git, github shorthand, URL
                if not spec.startswith(("file:", "link:")):
                    lock.outside.add(f"{name}@{spec}")
            else:
                found = [name, m.group(1), None, None]
            entry = None
    flush()
    if not lock.packages and not lock.outside and not berry and "# yarn lockfile" not in text:
        raise LockfileError("not a package-lock.json, pnpm-lock.yaml or yarn.lock")
    return lock


def parse(path: str | pathlib.Path, allow_empty: bool = False) -> Lock:
    """Read a lockfile. Raises LockfileError when the file isn't one: treating it
    as a lockfile with no packages would pass a check that looked at nothing."""
    p = pathlib.Path(path)
    try:
        text = p.read_text(encoding="utf-8-sig")
        if allow_empty and not text.strip():
            return Lock()
        if p.name.endswith(".json") or text.lstrip().startswith("{"):
            try:
                pnpm = _is_pnpm_json(_loads_relaxed(text))
            except ValueError:
                pnpm = False
            return _pnpm(text) if pnpm else _npm(text)
        if re.search(r"^lockfileVersion:", text, re.M):
            return _pnpm(text)
        return _yarn(text)
    except (AttributeError, TypeError, RecursionError) as e:
        raise LockfileError(f"cannot read {path}: unexpected layout ({type(e).__name__})") from None
    except (OSError, ValueError) as e:
        reason = e.strerror if isinstance(e, OSError) else e
        raise LockfileError(f"cannot read {path}: {reason}") from None


def read(path: str | pathlib.Path) -> set[tuple[str, str]]:
    return parse(path).packages


def changes(old: set[tuple[str, str]], new: set[tuple[str, str]]) -> list[tuple[str, str, str | None]]:
    """(name, new_version, version it replaced or None) for every version that is new in the tree."""
    old_by_name: dict[str, set[str]] = {}
    for n, v in old:
        old_by_name.setdefault(n, set()).add(v)
    out = []
    for n, v in sorted(new - old):
        prev = old_by_name.get(n)
        out.append((n, v, max(prev, key=semver.key) if prev else None))
    return out


def repinned(old: Lock, new: Lock) -> list[tuple[str, str]]:
    """Versions in both lockfiles whose checksum changed, or whose URL changed
    with no checksum to vouch for it. The version number didn't move, so
    changes() doesn't list them."""
    out = []
    for k in sorted(old.packages & new.packages):
        before = {p.content for p in old.pins.get(k, ())}
        if {p.content for p in new.pins.get(k, ())} - before:
            out.append(k)
    return out
