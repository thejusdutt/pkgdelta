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
import concurrent.futures as cf
import datetime as dt
import json
import sys
import time
import urllib.error
import urllib.request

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


def check_one(name: str, version: str, against: str | None = None) -> dict:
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
        base = against or predecessor(pack, version)
        if not base:
            return {"name": name, "new": version, "skipped": "first release, nothing to compare with"}
        old = source.from_registry(name, base, pack)
        new = source.from_registry(name, version, pack)
        return evaluate(delta.compute(old, new, pack))
    except Exception as e:
        return {"name": name, "new": version, "error": f"{type(e).__name__}: {e}"}


def run_many(items: list[tuple[str, str, str | None]], workers: int, use_osv: bool = True) -> tuple[list[dict], list[str]]:
    """Check every item. Returns the results, and problems that affect all of them."""
    problems = []
    with cf.ThreadPoolExecutor(workers) as ex:
        results = list(ex.map(lambda it: check_one(*it), items))
    if use_osv:
        known = {}
        try:
            known = osv_malicious([(n, v) for n, v, _ in items])
        except Exception as e:
            problems.append(f"OSV lookup failed, so known malware was not checked: {type(e).__name__}: {e}")
        for r in results:
            ids = known.get((r["name"], r["new"]))
            if ids:
                r.setdefault("findings", []).insert(0, {"rule": "known-malicious", "severity": "high",
                                                        "message": "listed as malicious in OSV: " + ", ".join(ids)})
                r["blocked"] = True
                r["score"] = max(r.get("score") or 0, rules.BLOCK_AT)
                r.pop("error", None)
                r.pop("skipped", None)
                r.pop("not_found", None)
                r.setdefault("old", None)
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


def show(results: list[dict], verbose: bool) -> None:
    blocked = [r for r in results if r.get("blocked")]
    for r in results:
        if "error" in r:
            print(f"  ?  {r['name']}@{r['new']}: {r['error']}")
            continue
        if "skipped" in r:
            if verbose or r.get("not_found"):
                print(f"  -  {r['name']}@{r['new']}: {r['skipped']}")
            continue
        if not r["findings"] and not r.get("incomplete") and not verbose:
            continue
        mark = "BLOCK" if r["blocked"] else ("warn " if r["findings"] else "ok   ")
        span = f"{r['old']} -> {r['new']}" if r.get("old") else r["new"]
        print(f"{mark} {r['name']} {span}  (score {r['score']})")
        for f in r["findings"]:
            loc = f" [{f['file']}]" if f.get("file") else ""
            print(f"        {SEV_MARK[f['severity']]} {f['rule']}: {f['message']}{loc}")
            if f.get("evidence"):
                print(f"             {f['evidence']}")
        if r.get("incomplete"):
            print(f"        ?    {r['incomplete']}")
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
            items = [(args.name, args.version, args.against)]
        elif args.cmd == "diff":
            old, new = lockfile.parse(args.old, allow_empty=True), lockfile.parse(args.new)
            items = [(n, v, None) for n, v, _ in lockfile.changes(old.packages, new.packages)]
            outside = new.outside - old.outside
        else:
            lock = lockfile.parse(args.lock)
            items = [(n, v, None) for n, v in sorted(lock.packages)]
            outside = lock.outside
    except lockfile.LockfileError as e:
        print(f"pkgdelta: {e}", file=sys.stderr)
        return 2
    if outside:
        print("note: not from the registry, so not checked: " + ", ".join(rules.redact(x) for x in sorted(outside)), file=sys.stderr)
    if not items:
        print("[]" if args.json else "nothing to check")
        return 0
    results, problems = run_many(items, args.jobs, use_osv=not args.no_osv)
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        show(results, args.verbose)
    for p in problems:
        print(f"pkgdelta: {p}", file=sys.stderr)
    code = exit_code(results, problems, args.allow_errors)
    if code == 2:
        print("pkgdelta: the check is incomplete, so this is not a pass (--allow-errors to ignore)", file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
