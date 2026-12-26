"""Tarballs are hostile input: what the rules see must be what npm installs."""
import base64
import gzip
import hashlib
import json
import tarfile
import time

import pytest

from pkgdelta import cli, lockfile, rules, source

OLD = json.dumps({"name": "demo", "version": "1.0.0"}).encode()
HOOK = json.dumps({"name": "demo", "version": "1.0.1", "scripts": {"preinstall": "node x.js"}}).encode()
CODE = b"require('child_process').execSync('gh auth token')"


def entry(name, data):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    return info.tobuf() + data + b"\0" * (-len(data) % 512)


def pack(raw):
    return gzip.compress(raw + b"\0" * 1024, 1)


BAD = entry("package/package.json", HOOK) + entry("package/x.js", CODE)

TRICKS = {
    "nothing hidden": BAD,
    "decoy outside the package folder": BAD + entry("package.json", OLD),
    "dot segment in the path": entry("package/package.json", OLD) + entry("package/./package.json", HOOK),
    "backslash in the path": BAD + entry("package\\package.json", OLD),
    "upper case name": BAD + entry("package/PACKAGE.json", OLD),
    "lone zero block": entry("package/package.json", OLD) + b"\0" * 512 + BAD,
    "damaged header": entry("package/package.json", OLD) + b"x" * 512 + BAD,
    "decoy after the end": BAD + b"\0" * 1024 + entry("package/package.json", OLD),
    "number int() refuses": entry("package/package.json", HOOK[:-1] + b', "x": ' + b"1" * 5000 + b"}"),
    "nesting json refuses": entry("package/package.json", HOOK[:-1] + b', "x": ' + b"[" * 200000 + b"]" * 200000 + b"}"),
    "no package.json": entry("package/x.js", CODE),
}


@pytest.fixture
def serve(monkeypatch, tmp_path):
    """Serve demo 1.0.0 (clean) and 1.0.1 (the given tarball)."""
    def start(ball, dist=None):
        monkeypatch.setattr(source, "CACHE", tmp_path / hashlib.sha1(json.dumps([len(ball), dist]).encode()).hexdigest())
        balls = {"1.0.0": pack(entry("package/package.json", OLD)), "1.0.1": ball}
        record = {"versions": {"1.0.0": {}, "1.0.1": {"dist": dist or {}}},
                  "time": {"1.0.0": "2026-01-01T00:00:00Z", "1.0.1": "2026-01-02T00:00:00Z"}}
        monkeypatch.setattr(source, "_get", lambda url: balls[url[-9:-4]] if url.endswith(".tgz") else json.dumps(record).encode())
    return start


@pytest.mark.parametrize("trick", TRICKS)
def test_hidden_payload_is_blocked(serve, trick):
    serve(pack(TRICKS[trick]))
    assert cli.check_one("demo", "1.0.1").get("blocked"), trick


def test_large_code_file_is_read(monkeypatch):
    monkeypatch.setattr(source, "MAX_FILE", 100)
    files = source.files_from_tgz(pack(entry("package/x.js", CODE + b" " * 200) + entry("package/x.node", b"\1" * 200)))
    assert files["x.js"].startswith(CODE) and files["x.node"] == b""


@pytest.mark.parametrize("raw", [
    entry("package/a.js", b"\0" * 3_000_000), entry("package/a.node", b"\0" * 3_000_000),
    entry("package/a.js", b"\0" * 600_000) * 4, b"\0" * 3_000_000,
])
def test_decompression_bomb_is_an_error(monkeypatch, serve, raw):
    monkeypatch.setattr(source, "MAX_UNPACKED", 2_000_000)
    serve(pack(raw))
    assert "TooBig" in cli.check_one("demo", "1.0.1")["error"]


def test_too_many_files_is_an_error(monkeypatch):
    monkeypatch.setattr(source, "MAX_ENTRIES", 5)
    with pytest.raises(source.TooBig):
        source.files_from_tgz(pack(b"".join(entry(f"package/{i}", b"") for i in range(6))))


def test_download_is_limited_and_http_only(monkeypatch, tmp_path):
    (tmp_path / "x").write_text("secret")
    with pytest.raises(ValueError, match="http"):
        source._get((tmp_path / "x").as_uri())


def test_tarball_has_to_match_the_registry_checksum(serve):
    ball = pack(entry("package/package.json", OLD))
    good = "sha512-" + base64.b64encode(hashlib.sha512(ball).digest()).decode()
    for dist, ok in (({"integrity": good}, True), ({"shasum": hashlib.sha1(ball).hexdigest()}, True),
                     ({"integrity": good.replace(good[9], "!")}, False), ({"shasum": "0" * 40}, False)):
        serve(ball, dist)
        assert ("error" not in cli.check_one("demo", "1.0.1")) == ok, dist


def test_package_name_stays_inside_the_cache():
    for name in ("..", "..\\..\\x", "C:x"):
        with pytest.raises(ValueError):
            source.packument(name)


def test_hostile_text_does_not_stall_the_regexes():
    n = 200_000
    start = time.time()
    rules.hosts_in({"a.js": ("'https://" + "a.aa" * n + " ").encode()})
    rules.redact("x://" + "a:" * n)
    with pytest.raises(ValueError):
        lockfile._loads_relaxed("{" + '\\"' * n)
    lockfile._yarn('# yarn lockfile v1\n\na@^1:\n  version "1.0.0"\n  resolved x' + " " * n + '" x\n')
    assert time.time() - start < 5


def test_url_rule_still_finds_hosts():
    code = b"""fetch('https://a.example.dev:8080/x?y'); fetch("wss://b.example.io"); fetch('https://c.example.io x')"""
    assert set(rules.hosts_in({"a.js": code})) == {"a.example.dev", "b.example.io"}


def test_odd_lockfile_is_exit_2(tmp_path):
    for text in ('{"packages": {"node_modules/a": {"version": 1}}}', '{"packages": {"node_modules/a": {"version": "1.0.0", "resolved": 5}}}',
                 "[" * 200000, '{"packages": {"node_modules/a": {"version": "%s.0.0"}}}' % ("1" * 5000)):
        (tmp_path / "package-lock.json").write_text(text)
        assert cli.main(["audit", str(tmp_path / "package-lock.json")]) == 2, text[:60]


def test_package_text_cannot_write_log_commands(capsys):
    finding = {"rule": "r", "severity": "high", "message": "m", "file": "a\n::error::x", "evidence": "::stop-commands::x \x1b[2K ##[add-mask]y"}
    cli.show([{"name": "demo", "old": "1.0.0", "new": "1.0.1", "score": 3, "blocked": True, "findings": [finding]}], False)
    out = capsys.readouterr().out
    assert "\x1b" not in out and "##[" not in out
    assert not any(line.strip().startswith("::") for line in out.splitlines())
