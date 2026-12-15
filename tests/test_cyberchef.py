from __future__ import annotations

import base64
import hashlib
import re
import struct
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from triage_web import cyberchef, server

_SCRIPT_RE = re.compile(rb"<script(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL)

CC_HTML = (
    b"<html><head><script>console.log('loading')</script></head>"
    b'<body><script src="assets/main.js" defer></script>'
    b"<script>console.log('ie')</script></body></html>"
)

VALID_MEMBERS = [
    ("CyberChef_v9.9.9.html", CC_HTML),
    ("assets/", b""),
    ("assets/main.js", b"void 0;"),
    ("assets/main.css", b"body{}"),
    ("assets/f.ttf", b"\x00\x01"),
    ("assets/fonts/", b""),
    ("assets/fonts/r.fnt", b"font"),
    ("images/", b""),
    ("images/a.png", b"\x89PNG"),
    ("modules/", b""),
    ("modules/Foo.js", b"export default 1;"),
    ("modules/Foo.js.br", b"brbrbr"),
    ("modules/Foo.js.gz", b"gzgzgz"),
    ("assets/tesseract/", b""),
    ("assets/tesseract/lang-data/", b""),
    ("assets/tesseract/lang-data/eng.traineddata.gz", b"traineddata"),
    ("ChefWorker.js.LICENSE.txt", b"license text"),
]


def fake_zip(path: Path, members: list[tuple[str, bytes]], overrides: dict[int, dict] | None = None) -> Path:
    overrides = overrides or {}
    with zipfile.ZipFile(path, "w") as zf:
        for i, (name, data) in enumerate(members):
            info = zipfile.ZipInfo(name)
            info.external_attr = (0o040755 << 16) if name.endswith("/") else (0o100644 << 16)
            info.create_system = 3
            for k, v in overrides.get(i, {}).items():
                setattr(info, k, v)
            zf.NameToInfo.pop(name, None)
            zf.writestr(info, data)
    return path


def _set_encrypted_flag(zip_path: Path, member_name: str) -> None:
    data = bytearray(zip_path.read_bytes())
    target = member_name.encode()
    pos = 0
    while True:
        pos = data.find(b"PK\x01\x02", pos)
        if pos == -1:
            break
        fn_len = struct.unpack_from("<H", data, pos + 28)[0]
        ef_len = struct.unpack_from("<H", data, pos + 30)[0]
        fc_len = struct.unpack_from("<H", data, pos + 32)[0]
        name = bytes(data[pos + 46 : pos + 46 + fn_len])
        if name == target:
            flag = struct.unpack_from("<H", data, pos + 8)[0]
            struct.pack_into("<H", data, pos + 8, flag | 0x1)
            break
        pos += 46 + fn_len + ef_len + fc_len
    zip_path.write_bytes(bytes(data))


def _write_entry(root: Path, version: str = "9.9.9") -> Path:
    root.mkdir(parents=True, exist_ok=True)
    entry_path = root / f"CyberChef_v{version}.html"
    entry_path.write_text(
        "<html><head><script>console.log('loading')</script></head>"
        '<body><script src="assets/main.js" defer></script>'
        "<script>console.log('ie')</script></body></html>",
        encoding="utf-8",
    )
    (root / "assets").mkdir(exist_ok=True)
    (root / "assets" / "main.js").write_text("void 0;", encoding="utf-8")
    (root / "assets" / "main.css").write_text("body{}", encoding="utf-8")
    return entry_path


@pytest.fixture
def installed_dir(tmp_path, monkeypatch):
    root = tmp_path / "cc"
    _write_entry(root)
    monkeypatch.setenv("TRIAGE_CYBERCHEF_DIR", str(root))
    return root


@pytest.fixture
def cc_client(installed_dir, monkeypatch):
    monkeypatch.setenv("TRIAGE_TRUSTED_HOSTS", "testserver,localhost")
    return TestClient(server.app)


def test_api_cyberchef_reports_installed_status(cc_client) -> None:
    r = cc_client.get("/api/cyberchef", headers={"Host": "localhost:8888"})
    assert r.status_code == 200
    assert r.json() == {
        "installed": True,
        "version": "9.9.9",
        "url": "http://cyberchef.localhost:8888/",
        "detail": None,
    }


def test_cyberchef_host_serves_the_entry_and_triage_host_does_not(cc_client) -> None:
    r = cc_client.get("/", headers={"Host": "cyberchef.localhost:8888"})
    assert r.status_code == 200
    assert "content-security-policy" in r.headers
    assert "console.log('loading')" in r.text

    r2 = cc_client.get("/", headers={"Host": "testserver"})
    assert "console.log('loading')" not in r2.text


def test_cyberchef_host_serves_assets_and_triage_host_404s(cc_client) -> None:
    r = cc_client.get("/assets/main.js", headers={"Host": "cyberchef.localhost:8888"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/javascript")

    r2 = cc_client.get("/assets/main.js", headers={"Host": "testserver"})
    assert r2.status_code == 404


def test_csp_lists_one_hash_per_inline_script_and_the_full_directive_set(installed_dir) -> None:
    entry_path, _ = cyberchef.entry(installed_dir)
    policy = cyberchef.csp(entry_path)
    data = entry_path.read_bytes()
    scripts = _SCRIPT_RE.findall(data)
    assert len(scripts) == 2
    for s in scripts:
        digest = base64.b64encode(hashlib.sha256(s).digest()).decode("ascii")
        assert f"sha256-{digest}" in policy
    assert policy.count("sha256-") == 2
    assert "script-src" in policy
    assert "wasm-unsafe-eval" in policy
    assert "default-src 'none'" in policy
    assert "object-src 'none'" in policy
    assert "frame-ancestors 'none'" in policy


def test_entry_returns_none_when_the_root_does_not_exist(tmp_path) -> None:
    assert cyberchef.entry(tmp_path / "missing") is None


def test_entry_returns_none_when_the_root_has_no_matching_file(tmp_path) -> None:
    assert cyberchef.entry(tmp_path) is None


def test_entry_skips_a_matching_name_that_is_a_directory(tmp_path) -> None:
    (tmp_path / "CyberChef_v1.2.3.html").mkdir()
    assert cyberchef.entry(tmp_path) is None


class _RaisingEntry:
    name = "CyberChef_v1.2.3.html"

    def is_file(self, follow_symlinks=False):
        raise OSError("boom")


class _FakeScandir:
    def __enter__(self):
        return iter([_RaisingEntry()])

    def __exit__(self, *exc_info):
        return False


def test_entry_skips_a_name_whose_is_file_check_raises(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(cyberchef.os, "scandir", lambda root: _FakeScandir())
    assert cyberchef.entry(tmp_path) is None


def test_resolve_rejects_bad_names_and_unreadable_targets(installed_dir) -> None:
    assert cyberchef.resolve("", installed_dir) is None
    assert cyberchef.resolve("a\\b.js", installed_dir) is None
    assert cyberchef.resolve("a\x00.js", installed_dir) is None
    assert cyberchef.resolve("../x.js", installed_dir) is None
    assert cyberchef.resolve("./x.js", installed_dir) is None
    assert cyberchef.resolve("noext", installed_dir) is None
    assert cyberchef.resolve("missing.js", installed_dir) is None
    (installed_dir / "adir.js").mkdir()
    assert cyberchef.resolve("adir.js", installed_dir) is None


class _BoomRoot:
    def resolve(self):
        raise OSError("boom")

    def __truediv__(self, other):
        return self


def test_resolve_returns_none_when_resolving_the_root_raises() -> None:
    assert cyberchef.resolve("ok.js", _BoomRoot()) is None


def test_resolve_rejects_a_symlink_that_escapes_the_root(installed_dir, tmp_path) -> None:
    outside = tmp_path / "outside.js"
    outside.write_text("secret")
    try:
        (installed_dir / "escape.js").symlink_to(outside)
    except OSError:
        pytest.skip("symlinks are not available in this environment")
    assert cyberchef.resolve("escape.js", installed_dir) is None


class _EscapeRoot:
    def __init__(self, inside: Path, outside: Path):
        self._paths = [inside, outside]

    def resolve(self):
        return self._paths.pop(0)

    def __truediv__(self, other):
        return self


def test_resolve_rejects_a_target_outside_the_resolved_root(tmp_path) -> None:
    inside = tmp_path / "inside"
    inside.mkdir()
    outside = tmp_path / "outside.js"
    outside.write_text("secret")
    assert cyberchef.resolve("whatever.js", _EscapeRoot(inside, outside)) is None


def test_split_host_returns_none_none_for_an_empty_host() -> None:
    assert cyberchef._split_host("") == (None, None)


def test_split_host_returns_none_none_for_a_malformed_ipv6_host() -> None:
    assert cyberchef._split_host("[::1") == (None, None)


def test_status_without_a_host_header_is_treated_as_non_loopback(installed_dir) -> None:
    body = cyberchef.status(None, "http", {"127.0.0.1", "localhost", "::1"})
    assert body["installed"] is True
    assert body["url"] is None
    assert body["detail"] == cyberchef._NON_LOOPBACK_DETAIL


def test_status_reports_not_installed_without_a_host(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("TRIAGE_CYBERCHEF_DIR", str(tmp_path / "absent"))
    body = cyberchef.status(None, "http", {"127.0.0.1", "localhost", "::1"})
    assert body["installed"] is False
    assert body["url"] is None


def test_status_reports_the_non_loopback_detail_for_a_lan_host(installed_dir) -> None:
    body = cyberchef.status("192.168.1.5:8888", "http", {"127.0.0.1", "localhost", "::1"})
    assert body["installed"] is True
    assert body["url"] is None
    assert body["detail"] == cyberchef._NON_LOOPBACK_DETAIL


def test_attach_rejects_a_mutating_method_on_the_cyberchef_host(cc_client) -> None:
    r = cc_client.post("/anything", headers={"Host": "cyberchef.localhost:8888"})
    assert r.status_code == 405
    assert r.headers["allow"] == "GET, HEAD"


def test_attach_answers_404_when_not_installed_on_the_cyberchef_host(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("TRIAGE_CYBERCHEF_DIR", str(tmp_path / "absent"))
    monkeypatch.setenv("TRIAGE_TRUSTED_HOSTS", "testserver,localhost")
    client = TestClient(server.app)
    r = client.get("/", headers={"Host": "cyberchef.localhost:8888"})
    assert r.status_code == 404
    assert r.json() == {"detail": "CyberChef is not installed"}


def test_attach_answers_404_for_an_unresolvable_path_on_the_cyberchef_host(cc_client) -> None:
    r = cc_client.get("/does/not/exist.js", headers={"Host": "cyberchef.localhost:8888"})
    assert r.status_code == 404
    assert r.json() == {"detail": "Not found"}


def test_install_wraps_a_plain_os_error_opening_the_zip(tmp_path, monkeypatch) -> None:
    zip_path = tmp_path / "ok.zip"
    zip_path.write_bytes(b"PK\x03\x04")

    def _boom(path):
        raise OSError("boom")

    monkeypatch.setattr(cyberchef.zipfile, "ZipFile", _boom)
    with pytest.raises(cyberchef.InstallError, match="cannot read"):
        cyberchef.install(zip_path, tmp_path / "d")


@pytest.fixture
def good_install(tmp_path):
    zip_path = tmp_path / "good.zip"
    fake_zip(zip_path, VALID_MEMBERS)
    dest = tmp_path / "install"
    cyberchef.install(zip_path, dest)
    return dest


def test_install_extracts_every_served_suffix_and_skips_br(tmp_path) -> None:
    zip_path = tmp_path / "good.zip"
    fake_zip(zip_path, VALID_MEMBERS)
    dest = tmp_path / "install"
    result_dest, version = cyberchef.install(zip_path, dest)
    assert result_dest == dest
    assert version == "9.9.9"
    assert not (dest / "modules" / "Foo.js.br").exists()
    assert (dest / "modules" / "Foo.js").read_bytes() == b"export default 1;"
    assert (dest / "modules" / "Foo.js.gz").read_bytes() == b"gzgzgz"
    assert (dest / "assets" / "tesseract" / "lang-data" / "eng.traineddata.gz").read_bytes() == b"traineddata"
    assert (dest / "ChefWorker.js.LICENSE.txt").read_bytes() == b"license text"
    ent = cyberchef.entry(dest)
    assert ent is not None
    assert ent[1] == "9.9.9"


def test_a_hostile_zip_against_a_fresh_destination_creates_nothing(tmp_path) -> None:
    zip_path = tmp_path / "evil.zip"
    fake_zip(zip_path, [*VALID_MEMBERS, ("../evil.js", b"x")])
    dest = tmp_path / "fresh"
    with pytest.raises(cyberchef.InstallError):
        cyberchef.install(zip_path, dest)
    assert not dest.exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["evil.zip"]


HOSTILE_EXTRA_MEMBERS = [
    [("../evil.js", b"x")],
    [("a/../../evil.js", b"x")],
    [("/abs.js", b"x")],
    [("C:evil.js", b"x")],
]


@pytest.mark.parametrize("extra", HOSTILE_EXTRA_MEMBERS)
def test_hostile_member_names_leave_the_existing_install_untouched(tmp_path, good_install, extra) -> None:
    zip_path = tmp_path / "evil.zip"
    fake_zip(zip_path, [*VALID_MEMBERS, *extra])
    dest = good_install
    before = (dest / "CyberChef_v9.9.9.html").read_bytes()
    with pytest.raises(cyberchef.InstallError):
        cyberchef.install(zip_path, dest)
    assert (dest / "CyberChef_v9.9.9.html").read_bytes() == before
    assert sorted(p.name for p in dest.parent.iterdir()) == ["evil.zip", "good.zip", "install"]


def test_a_symlink_member_is_refused(tmp_path, good_install) -> None:
    zip_path = tmp_path / "evil.zip"
    fake_zip(zip_path, [*VALID_MEMBERS, ("link.js", b"x")], overrides={17: {"external_attr": 0o120777 << 16}})
    with pytest.raises(cyberchef.InstallError):
        cyberchef.install(zip_path, good_install)


@pytest.mark.parametrize("extra_name", ["assets/main.js", "Assets/Main.JS"])
def test_duplicate_member_names_are_refused(tmp_path, good_install, extra_name) -> None:
    zip_path = tmp_path / "dup.zip"
    fake_zip(zip_path, [*VALID_MEMBERS, (extra_name, b"dup")])
    with pytest.raises(cyberchef.InstallError):
        cyberchef.install(zip_path, good_install)


def test_a_member_count_above_the_cap_is_refused(tmp_path, good_install, monkeypatch) -> None:
    monkeypatch.setattr(cyberchef, "MAX_MEMBERS", 5)
    zip_path = tmp_path / "flood.zip"
    fake_zip(zip_path, VALID_MEMBERS)
    with pytest.raises(cyberchef.InstallError):
        cyberchef.install(zip_path, good_install)


def test_a_member_above_the_per_member_cap_is_refused(tmp_path, good_install, monkeypatch) -> None:
    monkeypatch.setattr(cyberchef, "MAX_MEMBER_BYTES", 4)
    zip_path = tmp_path / "huge_member.zip"
    fake_zip(zip_path, VALID_MEMBERS)
    with pytest.raises(cyberchef.InstallError):
        cyberchef.install(zip_path, good_install)


def test_a_total_above_the_install_cap_is_refused(tmp_path, good_install, monkeypatch) -> None:
    monkeypatch.setattr(cyberchef, "MAX_INSTALL_BYTES", 10)
    zip_path = tmp_path / "huge_total.zip"
    fake_zip(zip_path, VALID_MEMBERS)
    with pytest.raises(cyberchef.InstallError):
        cyberchef.install(zip_path, good_install)


def test_an_encrypted_member_is_refused(tmp_path, good_install) -> None:
    zip_path = tmp_path / "encrypted.zip"
    fake_zip(zip_path, VALID_MEMBERS)
    _set_encrypted_flag(zip_path, "assets/main.js")
    with pytest.raises(cyberchef.InstallError):
        cyberchef.install(zip_path, good_install)


def test_a_zip_with_no_entry_html_is_refused(tmp_path, good_install) -> None:
    members = [m for m in VALID_MEMBERS if not m[0].endswith(".html")]
    zip_path = tmp_path / "noentry.zip"
    fake_zip(zip_path, members)
    with pytest.raises(cyberchef.InstallError):
        cyberchef.install(zip_path, good_install)


def test_a_zip_with_two_entry_htmls_is_refused(tmp_path, good_install) -> None:
    zip_path = tmp_path / "twoentries.zip"
    fake_zip(zip_path, [*VALID_MEMBERS, ("CyberChef_v1.0.0.html", CC_HTML)])
    with pytest.raises(cyberchef.InstallError):
        cyberchef.install(zip_path, good_install)


def test_a_zip_without_assets_main_js_is_refused(tmp_path, good_install) -> None:
    members = [m for m in VALID_MEMBERS if m[0] != "assets/main.js"]
    zip_path = tmp_path / "nomain.zip"
    fake_zip(zip_path, members)
    with pytest.raises(cyberchef.InstallError):
        cyberchef.install(zip_path, good_install)


def test_not_a_zip_and_a_missing_path_raise_distinct_messages(tmp_path) -> None:
    not_zip = tmp_path / "notzip.bin"
    not_zip.write_bytes(b"random bytes, not a zip")
    with pytest.raises(cyberchef.InstallError, match="not a valid zip file"):
        cyberchef.install(not_zip, tmp_path / "d1")

    missing = tmp_path / "missing.zip"
    with pytest.raises(cyberchef.InstallError, match="cannot read"):
        cyberchef.install(missing, tmp_path / "d2")


def test_destination_guard_allows_absent_empty_and_an_existing_cyberchef_install(tmp_path) -> None:
    zip_path = tmp_path / "good.zip"
    fake_zip(zip_path, VALID_MEMBERS)

    absent = tmp_path / "absent"
    cyberchef.install(zip_path, absent)
    assert cyberchef.entry(absent) is not None

    empty = tmp_path / "empty"
    empty.mkdir()
    cyberchef.install(zip_path, empty)
    assert cyberchef.entry(empty) is not None

    old_zip = tmp_path / "old.zip"
    fake_zip(
        old_zip,
        [
            ("CyberChef_v1.0.0.html", CC_HTML),
            ("assets/", b""),
            ("assets/main.js", b"old"),
            ("modules/", b""),
            ("modules/Old.js", b"old-mod"),
        ],
    )
    old = tmp_path / "old"
    cyberchef.install(old_zip, old)
    assert (old / "modules" / "Old.js").exists()
    cyberchef.install(zip_path, old)
    assert not (old / "modules" / "Old.js").exists()
    assert cyberchef.entry(old)[1] == "9.9.9"


def test_destination_guard_refuses_a_foreign_non_empty_directory(tmp_path) -> None:
    zip_path = tmp_path / "good.zip"
    fake_zip(zip_path, VALID_MEMBERS)
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    (foreign / "notes.txt").write_text("mine")
    with pytest.raises(cyberchef.InstallError):
        cyberchef.install(zip_path, foreign)
    assert (foreign / "notes.txt").read_text() == "mine"


def test_destination_guard_refuses_a_regular_file(tmp_path) -> None:
    zip_path = tmp_path / "good.zip"
    fake_zip(zip_path, VALID_MEMBERS)
    dest = tmp_path / "afile"
    dest.write_text("im a file")
    with pytest.raises(cyberchef.InstallError):
        cyberchef.install(zip_path, dest)
    assert dest.read_text() == "im a file"


def test_install_dir_env_override_wins(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("TRIAGE_CYBERCHEF_DIR", str(tmp_path / "custom"))
    assert cyberchef.install_dir() == tmp_path / "custom"


def test_install_dir_defaults_under_home_and_not_under_the_repo(monkeypatch) -> None:
    monkeypatch.delenv("TRIAGE_CYBERCHEF_DIR", raising=False)
    d = cyberchef.install_dir()
    assert d == Path.home() / ".triage" / "cyberchef"
    repo_root = Path(__file__).resolve().parent.parent
    assert not str(d).startswith(str(repo_root))


def test_main_install_prints_the_version_and_path(tmp_path, capsys) -> None:
    zip_path = tmp_path / "good.zip"
    fake_zip(zip_path, VALID_MEMBERS)
    dest = tmp_path / "install"
    rc = cyberchef.main(["install", str(zip_path), "--dir", str(dest)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "9.9.9" in out
    assert str(dest) in out


def test_main_install_with_a_bad_zip_returns_1_with_error_on_stderr(tmp_path, capsys) -> None:
    not_zip = tmp_path / "bad.zip"
    not_zip.write_bytes(b"nope")
    rc = cyberchef.main(["install", str(not_zip), "--dir", str(tmp_path / "d")])
    assert rc == 1
    assert capsys.readouterr().err.startswith("error:")


def test_main_install_with_an_uncreatable_destination_returns_1(tmp_path, capsys) -> None:
    zip_path = tmp_path / "good.zip"
    fake_zip(zip_path, VALID_MEMBERS)
    parent_is_file = tmp_path / "blocker"
    parent_is_file.write_text("im in the way")
    rc = cyberchef.main(["install", str(zip_path), "--dir", str(parent_is_file / "sub")])
    assert rc == 1
    assert capsys.readouterr().err.startswith("error:")


def test_main_with_no_subcommand_exits_2() -> None:
    with pytest.raises(SystemExit) as exc:
        cyberchef.main([])
    assert exc.value.code == 2


def test_triage_only_routes_404_with_headers_on_the_cyberchef_host(cc_client) -> None:
    for path in ("/api/health", "/api/info"):
        r = cc_client.get(path, headers={"Host": "cyberchef.localhost:8888"})
        assert r.status_code == 404
        assert r.json() == {"detail": "Not found"}
        assert r.headers["x-content-type-options"] == "nosniff"
        assert "content-security-policy" in r.headers


def test_unload_on_the_cyberchef_host_is_405_and_changes_nothing(cc_client, sample_path) -> None:
    with open(sample_path, "rb") as fh:
        cc_client.post("/api/load", files={"file": ("upload.bin", fh, "application/octet-stream")})
    assert server._session.loader is not None
    r = cc_client.post("/api/unload", headers={"Host": "cyberchef.localhost:8888"})
    assert r.status_code == 405
    assert r.headers["allow"] == "GET, HEAD"
    assert server._session.loader is not None
    server._session.loader.close()
    server._session.loader = None


def test_head_on_the_cyberchef_entry_has_no_body_but_the_same_headers(cc_client) -> None:
    r = cc_client.request("HEAD", "/", headers={"Host": "cyberchef.localhost:8888"})
    assert r.status_code == 200
    assert r.content == b""
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "content-security-policy" in r.headers


def test_unload_from_the_cyberchef_origin_is_still_rejected_by_the_origin_guard(cc_client, sample_path) -> None:
    with open(sample_path, "rb") as fh:
        cc_client.post("/api/load", files={"file": ("upload.bin", fh, "application/octet-stream")})
    assert server._session.loader is not None
    r = cc_client.post("/api/unload", headers={"Origin": "http://cyberchef.localhost:8888", "Host": "localhost:8888"})
    assert r.status_code == 403
    assert server._session.loader is not None
    server._session.loader.close()
    server._session.loader = None


@pytest.mark.parametrize("host", ["evil.example", "cyberchef.localhost.evil.example"])
def test_a_lookalike_host_is_still_rejected_by_the_trusted_host_check(cc_client, host) -> None:
    r = cc_client.get("/api/health", headers={"Host": host})
    assert r.status_code == 400


def test_a_malformed_bracket_host_is_400_not_500(cc_client) -> None:
    r = cc_client.get("/api/health", headers={"Host": "[::1"})
    assert r.status_code == 400


def test_the_triage_host_never_serves_the_cyberchef_entry_file_by_name(cc_client) -> None:
    r = cc_client.get("/CyberChef_v9.9.9.html", headers={"Host": "testserver"})
    assert r.status_code == 404


TRAVERSAL_PROBES = [
    "/..%2fsecret.js",
    "/..%5csecret.js",
    "/assets/..%2f..%2fsecret.js",
    "/assets/%00x.js",
    "//etc/passwd",
]


@pytest.mark.parametrize("probe", TRAVERSAL_PROBES)
def test_traversal_probes_404_and_never_leak_the_secret(cc_client, installed_dir, probe) -> None:
    secret = installed_dir.parent / "secret.js"
    secret.write_text("TOP SECRET")
    r = cc_client.get(probe, headers={"Host": "cyberchef.localhost:8888"})
    assert r.status_code == 404
    assert "TOP SECRET" not in r.text


def test_an_unknown_suffix_is_404(cc_client, installed_dir) -> None:
    (installed_dir / "weird.py").write_text("print(1)")
    r = cc_client.get("/weird.py", headers={"Host": "cyberchef.localhost:8888"})
    assert r.status_code == 404


def test_a_br_file_is_404_even_though_it_exists_on_disk(cc_client, installed_dir) -> None:
    (installed_dir / "modules").mkdir(exist_ok=True)
    (installed_dir / "modules" / "Foo.js.br").write_bytes(b"brbr")
    r = cc_client.get("/modules/Foo.js.br", headers={"Host": "cyberchef.localhost:8888"})
    assert r.status_code == 404


def test_a_directory_path_is_404(cc_client, installed_dir) -> None:
    r = cc_client.get("/assets/", headers={"Host": "cyberchef.localhost:8888"})
    assert r.status_code == 404


def test_a_symlinked_file_outside_the_tree_is_404(cc_client, installed_dir) -> None:
    outside = installed_dir.parent / "outside.js"
    outside.write_text("secret")
    try:
        (installed_dir / "escape.js").symlink_to(outside)
    except OSError:
        pytest.skip("symlinks are not available in this environment")
    r = cc_client.get("/escape.js", headers={"Host": "cyberchef.localhost:8888"})
    assert r.status_code == 404


def test_resolve_rejects_colon_and_wildcard_names(installed_dir) -> None:
    assert cyberchef.resolve("weird:name.js", installed_dir) is None
    assert cyberchef.resolve("wild*card.js", installed_dir) is None


ALL_MEDIA_SUFFIXES = sorted(cyberchef.MEDIA_TYPES.items())


@pytest.mark.parametrize(("suffix", "expected_type"), ALL_MEDIA_SUFFIXES)
def test_every_served_suffix_gets_its_exact_media_type(tmp_path, monkeypatch, suffix, expected_type) -> None:
    root = tmp_path / "cc"
    _write_entry(root)
    (root / f"f{suffix}").write_bytes(b"x")
    monkeypatch.setenv("TRIAGE_CYBERCHEF_DIR", str(root))
    monkeypatch.setenv("TRIAGE_TRUSTED_HOSTS", "testserver,localhost")
    client = TestClient(server.app)
    r = client.get(f"/f{suffix}", headers={"Host": "cyberchef.localhost:8888"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith(expected_type)
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["referrer-policy"] == "no-referrer"
    assert r.headers["cache-control"] == "no-cache"


def test_the_cyberchef_csp_directive_set_matches_the_spec_exactly(cc_client) -> None:
    r = cc_client.get("/", headers={"Host": "cyberchef.localhost:8888"})
    directives = {}
    for part in r.headers["content-security-policy"].split(";"):
        part = part.strip()
        name, _, rest = part.partition(" ")
        directives[name] = set(rest.split())
    assert directives["default-src"] == {"'none'"}
    assert directives["style-src"] == {"'self'", "'unsafe-inline'"}
    assert directives["connect-src"] == {"'self'", "blob:"}
    assert directives["worker-src"] == {"'self'", "blob:"}
    assert directives["object-src"] == {"'none'"}
    assert directives["base-uri"] == {"'none'"}
    assert directives["form-action"] == {"'none'"}
    assert directives["frame-ancestors"] == {"'none'"}
    script_src = directives["script-src"]
    assert "'self'" in script_src
    assert "'wasm-unsafe-eval'" in script_src
    assert "'unsafe-inline'" not in script_src
    assert not any(tok.startswith("'unsafe-eval'") for tok in script_src)
    assert sum(1 for tok in script_src if tok.startswith("'sha256-")) == 2


def test_rewriting_the_entry_changes_the_csp_hash_on_the_next_request(cc_client, installed_dir) -> None:
    r1 = cc_client.get("/", headers={"Host": "cyberchef.localhost:8888"})
    csp1 = r1.headers["content-security-policy"]
    entry_path = installed_dir / "CyberChef_v9.9.9.html"
    entry_path.write_text("<html><script>console.log('different')</script></html>", encoding="utf-8")
    r2 = cc_client.get("/", headers={"Host": "cyberchef.localhost:8888"})
    csp2 = r2.headers["content-security-policy"]
    assert csp1 != csp2


def test_not_installed_as_a_regular_file_is_clean(tmp_path, monkeypatch) -> None:
    dest = tmp_path / "notadir"
    dest.write_text("im a file, not an install")
    monkeypatch.setenv("TRIAGE_CYBERCHEF_DIR", str(dest))
    monkeypatch.setenv("TRIAGE_TRUSTED_HOSTS", "testserver,localhost")
    client = TestClient(server.app)
    r = client.get("/", headers={"Host": "cyberchef.localhost:8888"})
    assert r.status_code == 404
    body = client.get("/api/cyberchef", headers={"Host": "localhost:8888"}).json()
    assert body["installed"] is False


def test_moving_the_cyberchef_host_by_monkeypatch_moves_the_isolated_origin(cc_client, monkeypatch) -> None:
    monkeypatch.setattr(cyberchef, "CYBERCHEF_HOST", "cc.localhost")
    r = cc_client.get("/api/cyberchef", headers={"Host": "localhost:8888"})
    assert r.json()["url"] == "http://cc.localhost:8888/"
    r2 = cc_client.get("/", headers={"Host": "cc.localhost:8888"})
    assert r2.status_code == 200
    r3 = cc_client.get("/", headers={"Host": "cyberchef.localhost:8888"})
    assert r3.status_code == 400


def test_the_main_page_csp_is_untouched_by_cyberchef(cc_client) -> None:
    r = cc_client.get("/", headers={"Host": "testserver"})
    assert r.headers["content-security-policy"] == server.CSP_POLICY
    for token in ("blob:", "unsafe-eval", "wasm-unsafe-eval", "cyberchef"):
        assert token not in r.headers["content-security-policy"]
