"""pkgdelta: check npm updates against the package's own previous release.

  pkgdelta check <name> <new-version> [--against <old-version>]
  pkgdelta diff  <old-lockfile> <new-lockfile>
  pkgdelta audit <lockfile>
  pkgdelta local <package.tgz | package-dir>   (before you publish)

Exit codes: 0 nothing blocked, 1 a version is blocked, 2 the check could not be
completed (unreadable lockfile, registry or OSV unreachable) or wrong usage.
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures as cf
import datetime as dt
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.request

from dataclasses import dataclass

from . import delta, lockfile, rules, semver, source

SEV_MARK = {"high": "HIGH", "medium": "MED ", "low": "low "}


def predecessor(pack: dict, version: str) -> str | None:
    """Newest release below `version` that was published before it."""
    times = pack.get("time") or {}
    t = times.get(version)
    stable_only = not semver.is_prerelease(version)
    cands = []
    for v in pack.get("versions") or {}:
        if semver.parse(v) is None or "security" in v or semver.key(v) >= semver.key(version):
            continue
        if t and times.get(v) and times[v] >= t:
            continue
        cands.append(v)
    stable = [v for v in cands if not semver.is_prerelease(v)]
    if stable_only and stable:
        cands = stable
    return max(cands, key=semver.key) if cands else None


def dep_lookup(name: str, published: str | None):
    try:
        pack = source.packument(name)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise
    created = rules.first_published(pack)
    if not created or not published:
        return None
    a = dt.datetime.fromisoformat(created.replace("Z", "+00:00"))
    b = dt.datetime.fromisoformat(published.replace("Z", "+00:00"))
    hooks = any(k in (m.get("scripts") or {}) for m in (pack.get("versions") or {}).values() for k in rules.INSTALL_HOOKS)
    return (b - a).total_seconds() / 86400, hooks, rules._maintainers(pack)


def evaluate(d: delta.Delta) -> dict:
    """Run the rules. If a new dependency can't be looked up, keep the other
    findings and mark the result incomplete."""
    failed = []

    def lookup(name, published):
        try:
            return dep_lookup(name, published)
        except Exception as e:
            failed.append(f"could not look up new dependency {name}: {type(e).__name__}: {e}")
            return None

    out = rules.evaluate(d, lookup).as_dict()
    if failed:
        out["incomplete"] = "; ".join(failed)
    return out


def _osv_batch(chunk: list[tuple[str, str]], tries: int = 3) -> list[dict]:
    body = json.dumps({"queries": [{"package": {"name": n, "ecosystem": "npm"}, "version": v} for n, v in chunk]}).encode()
    for i in range(tries):
        try:
            req = urllib.request.Request("https://api.osv.dev/v1/querybatch", data=body,
                                         headers={"Content-Type": "application/json"})
            res = json.load(urllib.request.urlopen(req, timeout=120)).get("results", [])
            if len(res) != len(chunk):
                raise ValueError(f"asked about {len(chunk)} versions, got {len(res)} answers")
            return res
        except Exception:
            if i + 1 == tries:
                raise
            time.sleep(1.5 * (i + 1))
    return []


def osv_malicious(items: list[tuple[str, str]]) -> dict[tuple[str, str], list[str]]:
    """Known-malicious versions from OSV (MAL- ids), one batch request per 1000."""
    out: dict[tuple[str, str], list[str]] = {}
    for i in range(0, len(items), 1000):
        chunk = items[i:i + 1000]
        for (n, v), r in zip(chunk, _osv_batch(chunk)):
            mal = [x["id"] for x in r.get("vulns") or [] if x["id"].startswith("MAL-")]
            if mal:
                out[(n, v)] = mal
    return out


def unpublished(name: str, version: str) -> dict:
    return {"name": name, "old": None, "new": version, "score": rules.BLOCK_AT, "blocked": True,
            "findings": [{"rule": "unpublished", "severity": "high",
                          "message": "this version is no longer on the registry; npm removes malware this way. "
                                     "Treat any machine that installed it as compromised."}]}


HASHES = ("sha512", "sha384", "sha256", "sha1")


def check_pins(name: str, version: str, pack: dict, pins) -> tuple[dict | None, str | None]:
    """Compare what the lockfile pins with npm's tarball, the one the rules read.

    Returns (finding, reason it can't be verified). Every hash has to match: npm
    installs a tarball that matches any one of them, so a good hash next to a
    bad one proves nothing."""
    if not pins:
        return None, None
    url = ((pack.get("versions") or {}).get(version, {}).get("dist") or {}).get("tarball")

    def digests(data: bytes) -> dict[str, str]:
        return {a: base64.b64encode(hashlib.new(a, data).digest()).decode() for a in HASHES}

    have, unsure = None, None
    for pin in sorted(pins, key=lambda p: (sorted(p.hashes), p.url or "")):
        known = [h.split("?")[0] for h in sorted(pin.hashes) if h.split("-")[0] in HASHES]
        if len(known) < len(pin.hashes) or not known:
            if pin.url is None or not source.is_registry_url(pin.url, name, version):
                unsure = "the lockfile has no usable checksum for it" + (f" and downloads it from {rules.redact(pin.url)}" if pin.url else "")
        for h in known:
            alg, _, want = h.partition("-")
            have = have or digests(source.tarball_bytes(name, version, url))
            if have[alg].rstrip("=") == want.rstrip("="):
                continue
            # rule out a damaged copy in our own cache before accusing anyone
            have = digests(source.tarball_bytes(name, version, url, fresh=True))
            if have[alg].rstrip("=") == want.rstrip("="):
                continue
            return rules.Finding(
                "lockfile-mismatch", "high",
                "the lockfile's checksum is not that of the version on npm, so installing it gives different code",
                None, f"lockfile: {h[:30]}… npm: {alg}-{have[alg][:23]}…" + (f" from {pin.url}" if pin.url else "")).as_dict(), None
    return None, unsure


def check_one(name: str, version: str, against: str | None = None, pins=(), pins_only: bool = False) -> dict:
    """Check one version. pins_only: skip the comparison with the previous
    release, for a version that was already in the lockfile."""
    try:
        try:
            pack = source.packument(name)
            if version not in (pack.get("versions") or {}):
                pack = source.packument(name, max_age=0)  # published after we cached the record?
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
            return {"name": name, "new": version, "not_found": True,
                    "skipped": "not on the registry (a private package, or removed completely)"}
        if version not in (pack.get("versions") or {}):
            if version in (pack.get("time") or {}):
                return unpublished(name, version)
            return {"name": name, "new": version, "error": "version not found on the registry"}
        finding, unsure = check_pins(name, version, pack, pins)
        base = None if pins_only else against or predecessor(pack, version)
        if base:
            old = source.from_registry(name, base, pack)
            try:
                r = evaluate(delta.compute(old, source.from_registry(name, version, pack), pack))
            except source.Ambiguous as e:
                r = {"name": name, "old": base, "new": version}
                add_blocking(r, rules.Finding("ambiguous-package", "high", f"npm may install something else than what can be checked: {e}").as_dict())
        elif pins_only:
            r = {"name": name, "old": None, "new": version, "score": 0, "blocked": False, "findings": []}
        else:
            r = {"name": name, "new": version, "skipped": "first release, nothing to compare with"}
        if finding:
            add_blocking(r, finding)
        if unsure:
            r["incomplete"] = "; ".join(filter(None, [unsure, r.get("incomplete")]))
        return r
    except Exception as e:
        return {"name": name, "new": version, "error": f"{type(e).__name__}: {e}"}


def add_blocking(r: dict, finding: dict) -> None:
    """Put a finding that blocks by itself at the top of a result."""
    r.setdefault("old", None)
    r.setdefault("findings", []).insert(0, finding)
    r["score"] = (r.get("score") or 0) + rules.SCORE[finding["severity"]]
    r["blocked"] = True
    for k in ("error", "skipped", "not_found"):
        r.pop(k, None)


@dataclass(frozen=True)
class Item:
    name: str
    version: str
    against: str | None = None
    pins: frozenset = frozenset()
    pins_only: bool = False


def run_many(items: list[Item], workers: int, use_osv: bool = True) -> tuple[list[dict], list[str]]:
    """Check every item. Returns the results, and problems that affect all of them."""
    problems = []
    with cf.ThreadPoolExecutor(workers) as ex:
        results = list(ex.map(lambda i: check_one(i.name, i.version, i.against, i.pins, i.pins_only), items))
    if use_osv:
        known = {}
        try:
            known = osv_malicious([(i.name, i.version) for i in items])
        except Exception as e:
            problems.append(f"OSV lookup failed, so known malware was not checked: {type(e).__name__}: {e}")
        for r in results:
            ids = known.get((r["name"], r["new"]))
            if ids:
                add_blocking(r, {"rule": "known-malicious", "severity": "high",
                                 "message": "listed as malicious in OSV: " + ", ".join(ids)})
    return results, problems


def check_local(path: str, against: str | None) -> dict:
    """Compare a package you are about to publish with its last published release."""
    import os
    try:
        new = source.from_dir(path) if os.path.isdir(path) else source.from_tgz_file(path)
    except Exception as e:
        return {"name": path, "new": "?", "error": f"cannot read the package: {type(e).__name__}: {e}"}
    if not new.manifest.get("name"):
        return {"name": path, "new": "?", "error": "no package.json with a name in it"}
    try:
        return _compare_local(new, against)
    except Exception as e:
        return {"name": new.name, "new": new.version, "error": f"{type(e).__name__}: {e}"}


def _compare_local(new: source.Package, against: str | None) -> dict:
    try:
        pack = source.packument(new.name, max_age=0)
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
        return {"name": new.name, "new": new.version, "skipped": "not on the registry yet"}
    base = against or (pack.get("dist-tags") or {}).get("latest")
    if not base:
        return {"name": new.name, "new": new.version, "skipped": "no published release to compare with"}
    old = source.from_registry(new.name, base, pack)
    new.meta = {"maintainers": pack.get("maintainers") or []}
    return evaluate(delta.compute(old, new, pack))


def unchecked(results: list[dict]) -> list[dict]:
    return [r for r in results if "error" in r or "incomplete" in r]


def exit_code(results: list[dict], problems: list[str], allow_errors: bool) -> int:
    if any(r.get("blocked") for r in results):
        return 1
    if (problems or unchecked(results)) and not allow_errors:
        return 2
    return 0


# Control characters, and the ones that reorder text on screen
_UNPRINTABLE = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")


def plain(s) -> str:
    """Text from a package or lockfile, made safe to print: no terminal escapes,
    no line breaks, and nothing GitHub Actions would run as a log command."""
    s = _UNPRINTABLE.sub("\ufffd", str(s)).replace("##[", "# #[")
    return re.sub(r"^\s*::", ": :", s)


def show(results: list[dict], verbose: bool) -> None:
    blocked = [r for r in results if r.get("blocked")]
    for r in results:
        if "error" in r:
            print(plain(f"  ?  {r['name']}@{r['new']}: {r['error']}"))
            continue
        if "skipped" in r:
            if verbose or r.get("not_found"):
                print(plain(f"  -  {r['name']}@{r['new']}: {r['skipped']}"))
            if r.get("incomplete"):
                print(plain(f"  ?  {r['name']}@{r['new']}: {r['incomplete']}"))
            continue
        if not r["findings"] and not r.get("incomplete") and not verbose:
            continue
        mark = "BLOCK" if r["blocked"] else ("warn " if r["findings"] else "?    " if r.get("incomplete") else "ok   ")
        span = f"{r['old']} -> {r['new']}" if r.get("old") else r["new"]
        print(plain(f"{mark} {r['name']} {span}  (score {r['score']})"))
        for f in r["findings"]:
            loc = f" [{f['file']}]" if f.get("file") else ""
            print(plain(f"        {SEV_MARK[f['severity']]} {f['rule']}: {f['message']}{loc}"))
            if f.get("evidence"):
                print("             " + plain(f["evidence"]))
        if r.get("incomplete"):
            print(plain(f"        ?    {r['incomplete']}"))
    ok = sum(1 for r in results if "findings" in r)
    failed = len(unchecked(results))
    print(f"\n{len(results)} versions checked ({ok} compared), {len(blocked)} blocked"
          + (f", {failed} could not be checked." if failed else "."))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pkgdelta", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="check one package version")
    c.add_argument("name")
    c.add_argument("version")
    c.add_argument("--against", help="compare with this version instead of the previous release")
    d = sub.add_parser("diff", help="check every version a lockfile change brings in")
    d.add_argument("old")
    d.add_argument("new")
    a = sub.add_parser("audit", help="check every version in a lockfile against its previous release")
    a.add_argument("lock")
    lo = sub.add_parser("local", help="check a package you are about to publish against its last release")
    lo.add_argument("path", help="a .tgz from `npm pack`, or the package directory")
    lo.add_argument("--against", help="compare with this version instead of the latest release")
    for p in (c, d, a, lo):
        p.add_argument("--no-osv", action="store_true", help="skip the OSV known-malware lookup")
        p.add_argument("--allow-errors", action="store_true", help="exit 0 even when some checks could not be completed")
        p.add_argument("--json", action="store_true", help="print JSON")
        p.add_argument("-v", "--verbose", action="store_true")
        p.add_argument("-j", "--jobs", type=int, default=8)
    args = ap.parse_args(argv)

    if args.cmd == "local":
        results = [check_local(args.path, args.against)]
        print(json.dumps(results, indent=2)) if args.json else show(results, True)
        return exit_code(results, [], args.allow_errors)
    outside: set[str] = set()
    try:
        if args.cmd == "check":
            items = [Item(args.name, args.version, args.against)]
        elif args.cmd == "diff":
            old, new = lockfile.parse(args.old, allow_empty=True), lockfile.parse(args.new)
            items = [Item(n, v, pins=frozenset(new.pins.get((n, v), ()))) for n, v, _ in lockfile.changes(old.packages, new.packages)]
            items += [Item(*k, pins=frozenset(new.pins.get(k, ())), pins_only=True) for k in lockfile.repinned(old, new)]
            outside = new.outside - old.outside
        else:
            lock = lockfile.parse(args.lock)
            items = [Item(*k, pins=frozenset(lock.pins.get(k, ()))) for k in sorted(lock.packages)]
            outside = lock.outside
    except lockfile.LockfileError as e:
        print(plain(f"pkgdelta: {e}"), file=sys.stderr)
        return 2
    if outside:
        print(plain("note: not from the registry, so not checked: " + ", ".join(rules.redact(x) for x in sorted(outside))), file=sys.stderr)
    if not items:
        print("[]" if args.json else "nothing to check")
        return 0
    results, problems = run_many(items, args.jobs, use_osv=not args.no_osv)
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        show(results, args.verbose)
    for p in problems:
        print(plain(f"pkgdelta: {p}"), file=sys.stderr)
    code = exit_code(results, problems, args.allow_errors)
    if code == 2:
        print("pkgdelta: the check is incomplete, so this is not a pass (--allow-errors to ignore)", file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
