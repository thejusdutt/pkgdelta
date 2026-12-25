"""Read resolved (name, version) pairs from npm, pnpm and yarn lockfiles."""
from __future__ import annotations

import json
import pathlib
import re

from . import semver


class LockfileError(ValueError):
    """The file is not a lockfile this module can read."""


class Lock:
    """What a lockfile installs: registry packages, and everything else."""

    def __init__(self) -> None:
        self.packages: set[tuple[str, str]] = set()
        self.outside: set[str] = set()  # git, URL and tarball entries, which are not checked

    def add(self, name: str, version: str) -> None:
        if semver.parse(version):
            self.packages.add((name, version))
        else:
            self.outside.add(f"{name}@{version}")


def _split_alias(spec: str) -> tuple[str, str] | None:
    """`npm:real-name@1.2.3` -> (real-name, 1.2.3). The alias is only a folder
    name; the package that gets installed is the one after `npm:`."""
    if not spec.startswith("npm:"):
        return None
    spec = spec[4:]
    at = spec.rfind("@")
    return (spec[:at], spec[at + 1:]) if at > 0 else (spec, "")


def _npm(text: str) -> Lock:
    try:
        data = json.loads(text)
    except ValueError as e:
        raise LockfileError(f"not valid JSON ({e})") from None
    lock = Lock()
    pkgs = data.get("packages") if isinstance(data, dict) else None
    if isinstance(pkgs, dict):  # lockfile v2/v3
        for path, meta in pkgs.items():
            # paths outside node_modules are the project itself and its workspaces
            if "node_modules/" not in path or not isinstance(meta, dict) or meta.get("link"):
                continue
            ver = meta.get("version")
            name = meta.get("name") or path.split("node_modules/")[-1]
            res = meta.get("resolved") or ""
            web = res.startswith(("https://", "http://"))
            if ver and (not res or (web and ("registry" in res or res.endswith(".tgz")))):
                lock.add(name, ver)
            elif not res.startswith("file:"):
                lock.outside.add(f"{name}@{res}")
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
                    lock.add(*(_split_alias(ver) or (name, ver)))
                walk(meta.get("dependencies"))
    walk(deps)
    return lock


# `_` and `(` start pnpm's peer-dependency suffix: /foo/1.0.0_react@17.0.2, foo@1.0.0(react@17.0.2)
_PNPM_KEY = re.compile(r"^/?((?:@[^/@\s]+/)?[^@\s/]+)[@/](\d[^()\s:_/]*)(?:[(_/].*)?$")


_TRAILING_COMMA = re.compile(r'("(?:[^"\\]|\\.)*")|,(?=\s*[}\]])')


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
            keys = [k for sec in ("packages", "snapshots") for k in data.get(sec) or {}]
        elif re.search(r"^lockfileVersion:", doc, re.M):
            keys = _pnpm_yaml_keys(doc)
        else:
            raise LockfileError("unknown pnpm lockfile layout")
        for key in keys:
            k = _PNPM_KEY.match(key)
            if k:
                lock.add(k.group(1), k.group(2))
            elif "@file:" not in key and not key.startswith("file:"):
                lock.outside.add(key.split("(")[0])
    return lock


def _pnpm_yaml_keys(doc: str) -> list[str]:
    keys, section = [], None
    for line in doc.splitlines():
        if line and not line[0].isspace():
            section = line.rstrip().rstrip(":")
        elif section in ("packages", "snapshots"):
            m = re.match(r"^  (\S.*?):(?:\s+\{.*\})?\s*$", line)
            if m:
                keys.append(m.group(1).strip("'\""))
    if not keys and re.search(r"^packages:[ \t]*$", doc, re.M):
        raise LockfileError("unknown pnpm lockfile layout")
    return keys


def _yarn(text: str) -> Lock:
    lock = Lock()
    berry = re.search(r"^__metadata:", text, re.M) is not None
    entry = None  # (name, spec) of the current block
    for line in text.splitlines():
        if line and not line[0].isspace() and not line.startswith("#"):
            key = line.strip().rstrip(":").split(",")[0].strip().strip('"')
            at = key.find("@", 1)
            entry = (key[:at], key[at + 1:]) if at > 0 else None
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
        m = re.match(r'^\s+version\s+"?([^"\s]+)"?', line)
        if m:
            name, spec = entry
            alias = _split_alias(spec)
            if alias:
                lock.add(alias[0], m.group(1))
            elif ":" in spec or "/" in spec:  # git, github shorthand, URL
                if not spec.startswith(("file:", "link:")):
                    lock.outside.add(f"{name}@{spec}")
            else:
                lock.add(name, m.group(1))
            entry = None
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
    except (OSError, UnicodeDecodeError, LockfileError) as e:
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
