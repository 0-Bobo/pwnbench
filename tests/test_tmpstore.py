from __future__ import annotations

import os
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from triage_web import server, tmpstore


@pytest.fixture(autouse=True)
def _fresh_root(monkeypatch, tmp_path):
    tmpstore.cleanup()
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    yield
    tmpstore.cleanup()


@pytest.fixture
def app_client():
    server._session.reset()
    yield TestClient(server.app)
    if server._session.loader is not None:
        server._session.loader.close()
    server._session.reset()


def _age(path: Path, seconds: float) -> None:
    old = time.time() - seconds
    os.utime(path, (old, old))


def test_root_is_a_triage_prefixed_dir_under_the_tempdir(tmp_path) -> None:
    root = tmpstore.root()
    assert root.is_dir()
    assert root.parent == tmp_path.resolve()
    assert root.name.startswith("triage-")
    assert tmpstore.root() == root


def test_cleanup_removes_the_root_and_a_new_one_is_made_on_demand() -> None:
    root = tmpstore.root()
    (root / "f.bin").write_bytes(b"x")
    tmpstore.cleanup()
    assert not root.exists()
    tmpstore.cleanup()
    assert tmpstore.root().is_dir()


def test_root_is_recreated_if_deleted_externally() -> None:
    first = tmpstore.root()
    first.rmdir()
    assert tmpstore.root().is_dir()


def test_lifespan_sweeps_on_startup_and_cleans_up_on_shutdown(tmp_path) -> None:
    stale = tmp_path / "triage-localsim-dead"
    stale.mkdir()
    _age(stale, 10 * 86400)
    root = tmpstore.root()
    (root / "up.bin").write_bytes(b"x")
    with TestClient(server.app):
        assert not stale.exists()
        assert (root / "up.bin").exists()
    assert not root.exists()


def test_sweep_deletes_only_old_triage_owned_entries(tmp_path) -> None:
    own = tmpstore.root()
    old_dir = tmp_path / "triage-localsim-abc"
    old_dir.mkdir()
    (old_dir / "flag").write_text("x")
    old_smc = tmp_path / "triage_smc_1.elf"
    old_smc.write_bytes(b"x")
    old_member = tmp_path / "triage_member_a.bin"
    old_member.write_bytes(b"x")
    old_root = tmp_path / "triage-oldroot"
    old_root.mkdir()
    fresh = tmp_path / "triage-fresh"
    fresh.mkdir()
    foreign = tmp_path / "tmpabcd1234"
    foreign.write_bytes(b"x")
    foreign_dir = tmp_path / "notes"
    foreign_dir.mkdir()
    lookalike = tmp_path / "triageish.txt"
    lookalike.write_bytes(b"x")
    for p in (old_dir, old_smc, old_member, old_root, foreign, foreign_dir, lookalike, own):
        _age(p, 5 * 86400)
    _age(old_dir / "flag", 5 * 86400)

    removed = tmpstore.sweep_stale(ttl=86400)

    assert removed == 4
    for gone in (old_dir, old_smc, old_member, old_root):
        assert not gone.exists()
    for kept in (fresh, foreign, foreign_dir, lookalike, own):
        assert kept.exists()


def test_sweep_keeps_a_dir_with_a_recently_modified_child(tmp_path) -> None:
    busy = tmp_path / "triage-busy"
    busy.mkdir()
    (busy / "live.bin").write_bytes(b"x")
    _age(busy, 5 * 86400)
    assert tmpstore.sweep_stale(ttl=86400) == 0
    assert busy.exists()


def test_sweep_handles_an_unreadable_base(tmp_path) -> None:
    assert tmpstore.sweep_stale(tmp_path / "missing") == 0


def test_sweep_uses_the_env_ttl_by_default(tmp_path, monkeypatch) -> None:
    entry = tmp_path / "triage-x"
    entry.mkdir()
    _age(entry, 120)
    monkeypatch.setenv("TRIAGE_TMP_TTL_SECONDS", "60")
    assert tmpstore.sweep_stale() == 1


def test_sweep_removes_an_old_symlink_without_following_it(tmp_path) -> None:
    target = tmp_path / "keepme"
    target.mkdir()
    (target / "data").write_bytes(b"x")
    link = tmp_path / "triage-link"
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks unavailable")
    old = time.time() - 5 * 86400
    os.utime(link, (old, old), follow_symlinks=False)
    assert tmpstore.sweep_stale(ttl=86400) == 1
    assert not link.is_symlink()
    assert (target / "data").exists()


def test_env_numbers_fall_back_to_safe_defaults(monkeypatch) -> None:
    monkeypatch.delenv("TRIAGE_TMP_TTL_SECONDS", raising=False)
    monkeypatch.delenv("TRIAGE_TMP_MAX_MB", raising=False)
    assert tmpstore.ttl_seconds() == tmpstore.DEFAULT_TTL_SECONDS
    assert tmpstore.max_bytes() == tmpstore.DEFAULT_MAX_MB * 1024 * 1024
    for bad in ("abc", "-5", "0"):
        monkeypatch.setenv("TRIAGE_TMP_TTL_SECONDS", bad)
        monkeypatch.setenv("TRIAGE_TMP_MAX_MB", bad)
        assert tmpstore.ttl_seconds() == tmpstore.DEFAULT_TTL_SECONDS
        assert tmpstore.max_bytes() == tmpstore.DEFAULT_MAX_MB * 1024 * 1024
    monkeypatch.setenv("TRIAGE_TMP_TTL_SECONDS", "30")
    monkeypatch.setenv("TRIAGE_TMP_MAX_MB", "1")
    assert tmpstore.ttl_seconds() == 30
    assert tmpstore.max_bytes() == 1024 * 1024


def test_enforce_limits_is_a_noop_before_a_root_exists() -> None:
    assert tmpstore.enforce_limits() == 0


def test_lru_cap_evicts_the_oldest_entries_first(monkeypatch) -> None:
    monkeypatch.setenv("TRIAGE_TMP_MAX_MB", "1")
    root = tmpstore.root()
    names = ["a.bin", "b.bin", "c.bin"]
    for i, name in enumerate(names):
        f = root / name
        f.write_bytes(b"x" * 400 * 1024)
        _age(f, 300 - i * 100)
    d = root / "dir"
    d.mkdir()
    (d / "inner").write_bytes(b"x" * 10)
    removed = tmpstore.enforce_limits()
    assert removed == 1
    assert not (root / "a.bin").exists()
    assert (root / "b.bin").exists() and (root / "c.bin").exists() and d.exists()


def test_lru_cap_evicts_directories_by_their_tree_size(monkeypatch) -> None:
    monkeypatch.setenv("TRIAGE_TMP_MAX_MB", "1")
    root = tmpstore.root()
    big = root / "triage-localsim-big"
    big.mkdir()
    (big / "blob").write_bytes(b"x" * 1100 * 1024)
    _age(big / "blob", 500)
    _age(big, 500)
    new = root / "new.bin"
    new.write_bytes(b"x" * 10)
    tmpstore.enforce_limits()
    assert not big.exists()
    assert new.exists()


def test_lru_cap_never_evicts_protected_paths(monkeypatch) -> None:
    monkeypatch.setenv("TRIAGE_TMP_MAX_MB", "1")
    root = tmpstore.root()
    loaded = root / "loaded.bin"
    loaded.write_bytes(b"x" * 900 * 1024)
    _age(loaded, 900)
    other = root / "other.bin"
    other.write_bytes(b"x" * 300 * 1024)
    _age(other, 800)
    inside = root / "pdir"
    inside.mkdir()
    (inside / "nested.bin").write_bytes(b"x" * 10)
    _age(inside, 700)
    tmpstore.register_protected(lambda: [str(loaded), None, str(inside / "nested.bin")])
    try:
        tmpstore.enforce_limits(keep=[str(loaded)])
    finally:
        tmpstore.register_protected(None)
    assert loaded.exists()
    assert inside.exists()
    assert not other.exists()


def test_ttl_expires_old_entries_even_under_the_cap(monkeypatch) -> None:
    monkeypatch.setenv("TRIAGE_TMP_TTL_SECONDS", "60")
    root = tmpstore.root()
    stale = root / "stale.bin"
    stale.write_bytes(b"x")
    _age(stale, 600)
    fresh = root / "fresh.bin"
    fresh.write_bytes(b"x")
    assert tmpstore.enforce_limits() == 1
    assert not stale.exists() and fresh.exists()


def test_staging_dir_enforces_limits_and_returns_the_root(monkeypatch) -> None:
    monkeypatch.setenv("TRIAGE_TMP_TTL_SECONDS", "60")
    root = tmpstore.root()
    stale = root / "stale.bin"
    stale.write_bytes(b"x")
    _age(stale, 600)
    assert tmpstore.staging_dir() == str(root)
    assert not stale.exists()


def test_new_tempfile_lives_in_the_root_and_discard_removes_it() -> None:
    tmp = tmpstore.new_tempfile(suffix=".bin", prefix="triage_smc_")
    tmp.close()
    path = Path(tmp.name)
    assert path.parent == tmpstore.root()
    tmpstore.discard(path)
    assert not path.exists()


def test_discard_refuses_paths_outside_the_root(tmp_path) -> None:
    outside = tmp_path / "keep.txt"
    outside.write_text("x")
    tmpstore.discard(outside)
    tmpstore.discard(None)
    tmpstore.discard(tmpstore.root())
    assert outside.exists()
    assert tmpstore.root().exists()


def test_discard_without_a_root_is_a_noop(tmp_path) -> None:
    outside = tmp_path / "keep.txt"
    outside.write_text("x")
    tmpstore.discard(outside)
    assert outside.exists()


def test_make_workdir_is_inside_the_root_with_the_prefix() -> None:
    work = tmpstore.make_workdir("triage-localsim-")
    assert work.parent == tmpstore.root()
    assert work.name.startswith("triage-localsim-")


def test_remove_logs_and_survives_an_os_error(monkeypatch) -> None:
    f = tmpstore.root() / "x.bin"
    f.write_bytes(b"x")
    monkeypatch.setattr(Path, "unlink", lambda self, *a, **k: (_ for _ in ()).throw(OSError("busy")))
    tmpstore.discard(f)
    monkeypatch.undo()
    assert f.exists()


def test_newest_mtime_and_size_tolerate_vanished_paths(tmp_path) -> None:
    ghost = tmp_path / "ghost"
    assert tmpstore._newest_mtime(ghost) == 0.0
    assert tmpstore._size(ghost) == 0


def test_newest_mtime_skips_children_that_vanish(tmp_path, monkeypatch) -> None:
    d = tmp_path / "d"
    d.mkdir()
    (d / "c").write_bytes(b"x")
    real_lstat = Path.lstat

    def flaky(self):
        if self.name == "c":
            raise OSError("gone")
        return real_lstat(self)

    monkeypatch.setattr(Path, "lstat", flaky)
    assert tmpstore._newest_mtime(d) > 0


def test_upload_temp_files_are_removed_when_the_load_fails(app_client, tmp_path) -> None:
    root = tmpstore.root()
    r = app_client.post("/api/load", files={"file": ("junk.bin", b"not a binary at all", "application/octet-stream")})
    assert r.status_code in (200, 500)
    if r.status_code == 500:
        assert list(root.iterdir()) == []


def test_upload_temp_file_is_removed_when_the_body_read_raises(monkeypatch) -> None:
    import asyncio

    class Boom:
        filename = "x.bin"

        async def read(self, _n):
            raise RuntimeError("client went away")

    with pytest.raises(RuntimeError):
        asyncio.run(server._receive_upload(Boom(), suffix=".bin"))
    assert list(tmpstore.root().iterdir()) == []


def test_oversize_upload_leaves_nothing_behind(monkeypatch, app_client) -> None:
    monkeypatch.setattr(server, "_MAX_UPLOAD_BYTES", 8)
    r = app_client.post("/api/load", files={"file": ("big.bin", b"x" * 64, "application/octet-stream")})
    assert r.status_code == 413
    assert list(tmpstore.root().iterdir()) == []


def test_failed_stage_copy_removes_the_partial_destination(monkeypatch) -> None:
    root = tmpstore.root()
    src = root / "src.bin"
    src.write_bytes(b"x")

    def fail(_s, d):
        Path(d).write_bytes(b"partial")
        raise OSError("disk full")

    monkeypatch.setattr(server.shutil, "copy2", fail)
    out = server._stage_upload(str(src), "name.bin", "upload")
    assert out == str(src)
    assert not (root / "triage_name.bin").exists()


def test_pcap_upload_staged_file_is_removed_after_analysis(app_client) -> None:
    r = app_client.post(
        "/api/pcap/analyze", files={"file": ("a.pcap", b"definitely not a pcap", "application/octet-stream")}
    )
    assert r.status_code == 400
    assert list(tmpstore.root().iterdir()) == []


def test_autopwn_local_workdir_is_removed_even_when_solve_raises(monkeypatch, autopwn_samples) -> None:
    import triage_web.autopwn as autopwn

    created: list[Path] = []
    real = tmpstore.make_workdir

    def spy(prefix):
        p = real(prefix)
        created.append(p)
        return p

    monkeypatch.setattr(tmpstore, "make_workdir", spy)
    monkeypatch.setattr(autopwn, "solve", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    monkeypatch.setattr("triage_web.autopwn.strat_uaf.detect_self_listening", lambda _p: None)
    server._session.reset(path=str(autopwn_samples["ret2win"]))
    client = TestClient(server.app, raise_server_exceptions=False)
    monkeypatch.setattr(server, "_get_loader", lambda: None)
    r = client.post("/api/autopwn", params={"remote_host": "local"})
    assert r.status_code == 500
    assert len(created) == 1
    assert not created[0].exists()
    server._session.reset()


def test_autopwn_local_workdir_is_removed_when_the_stream_run_finishes(monkeypatch, autopwn_samples) -> None:
    import triage_web.autopwn as autopwn

    created: list[Path] = []
    real = tmpstore.make_workdir

    def spy(prefix):
        p = real(prefix)
        created.append(p)
        return p

    monkeypatch.setattr(tmpstore, "make_workdir", spy)
    monkeypatch.setattr(autopwn, "solve", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    monkeypatch.setattr("triage_web.autopwn.strat_uaf.detect_self_listening", lambda _p: None)
    server._session.reset(path=str(autopwn_samples["ret2win"]))
    monkeypatch.setattr(server, "_get_loader", lambda: None)
    client = TestClient(server.app)
    r = client.get("/api/autopwn/stream", params={"remote_host": "local"}, headers={"Origin": "http://localhost:8888"})
    assert r.status_code == 200
    assert "boom" in r.text
    assert len(created) == 1
    assert not created[0].exists()
    server._session.reset()


def test_autopwn_stream_resolve_failure_removes_the_workdir(monkeypatch) -> None:
    made: list[Path] = []

    def bad_resolve(_h, _p, cleanup=None, **_kwargs):
        wd = tmpstore.make_workdir("triage-localsim-")
        cleanup.append(wd)
        made.append(wd)
        raise RuntimeError("resolve failed")

    monkeypatch.setattr(server, "_resolve_remote", bad_resolve)
    monkeypatch.setattr(server, "_get_loader", lambda: None)
    server._session.reset(path="x")
    client = TestClient(server.app, raise_server_exceptions=False)
    r = client.get("/api/autopwn/stream", headers={"Origin": "http://localhost:8888"})
    assert r.status_code == 500
    assert made and not made[0].exists()
    server._session.reset()


def test_smc_work_file_is_removed_when_the_decode_raises(monkeypatch, vuln_samples) -> None:
    from triage_web.autopwn import strat_smc as smc

    monkeypatch.setattr(smc, "_decoder_region", lambda _b: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError):
        smc.solve_smc(str(vuln_samples["vuln_rwx"]))
    assert not list(tmpstore.root().glob("triage_smc_*"))


def test_protected_paths_cover_the_loaded_binary_and_companions() -> None:
    server._session.reset(path="/a", companions={"x": "/b"})
    try:
        assert server._protected_paths() == ["/a", "/b"]
    finally:
        server._session.reset()


def _upload_bin(app_client):
    return app_client.post("/api/load", files={"file": ("x.bin", b"MZ" + b"\0" * 64, "application/octet-stream")})


def test_failed_load_discards_the_staged_upload_on_a_loader_error(app_client, monkeypatch) -> None:
    def boom(_path):
        raise ValueError("unparseable")

    monkeypatch.setattr(server, "BinaryLoader", boom)
    r = _upload_bin(app_client)
    assert r.status_code == 500
    assert list(tmpstore.root().iterdir()) == []


def test_failed_load_discards_the_staged_upload_on_an_http_error(app_client, monkeypatch) -> None:
    class Stub:
        def close(self) -> None:
            pass

    monkeypatch.setattr(server, "BinaryLoader", lambda _p: Stub())
    monkeypatch.setattr(server, "HAS_CAPSTONE", False)
    r = _upload_bin(app_client)
    assert r.status_code == 400
    assert list(tmpstore.root().iterdir()) == []


def _zip_bytes() -> bytes:
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.txt", "hi")
    return buf.getvalue()


def test_archive_inspect_discards_the_staged_upload_on_a_refusal(app_client, monkeypatch) -> None:
    from triage_web import archives

    def refuse(*_a, **_k):
        raise archives.UnsafeArchiveError("nope")

    monkeypatch.setattr(archives, "inspect_archive", refuse)
    r = app_client.post("/api/archive/inspect", files={"file": ("a.zip", _zip_bytes(), "application/zip")})
    assert r.status_code == 400
    assert list(tmpstore.root().iterdir()) == []


def test_archive_inspect_discards_the_staged_upload_on_an_unexpected_error(monkeypatch) -> None:
    from triage_web import archives

    def explode(*_a, **_k):
        raise RuntimeError("boom")

    monkeypatch.setattr(archives, "inspect_archive", explode)
    client = TestClient(server.app, raise_server_exceptions=False)
    r = client.post("/api/archive/inspect", files={"file": ("a.zip", _zip_bytes(), "application/zip")})
    assert r.status_code == 500
    assert list(tmpstore.root().iterdir()) == []
