from __future__ import annotations

import io
import json
import tarfile
import zipfile
from types import SimpleNamespace

import fetch_openecsc_corpus as corpus
import pytest

ELF_MAGIC_PAYLOAD = b"\x7fELF" + b"\x00" * 12

SLOTS = [f"round-{r}/{c}0{n}" for r in range(1, 5) for c in ("pwn", "rev") for n in range(1, 4)]
SYNTHETIC_COMMIT = "a" * 40
SYNTHETIC_TREE_SHA = "b" * 40
OVERRIDE_INDICES = (5, 11, 23)


def _build_upstream_tree(slots: list[str] = SLOTS, override_indices: tuple[int, ...] = OVERRIDE_INDICES):
    overrides = {slots[i]: f"synthetic reason {i}" for i in override_indices if i < len(slots)}
    tree_entries: list[dict] = []
    blob_bytes: dict[str, bytes] = {}

    def add_blob(challenge: str, rel: str, content: bytes) -> None:
        sha = corpus.git_blob_sha(content)
        blob_bytes[sha] = content
        tree_entries.append(
            {"path": f"{challenge}/{rel}", "type": "blob", "sha": sha, "size": len(content), "mode": "100644"}
        )

    for index, challenge in enumerate(slots, start=1):
        category = challenge.split("/")[1][:3]
        dir_sha = corpus.git_blob_sha(challenge.encode())
        tree_entries.append({"path": challenge, "type": "tree", "sha": dir_sha, "size": 0, "mode": "040000"})

        has_endpoint = category == "pwn" or challenge in overrides
        challenge_json: dict = {
            "title": f"Synthetic {index}",
            "tags": [category],
            "files": [{"name": "chall", "path": "./attachments/chall"}],
        }
        if has_endpoint:
            challenge_json["endpoint"] = {"type": "tcp", "host": "example.invalid", "port": 1337}

        add_blob(challenge, "challenge.json", json.dumps(challenge_json).encode())
        add_blob(challenge, "flags.txt", b"^synthetic_flag$\n")
        add_blob(challenge, "title.txt", f"Synthetic {index}\n".encode())
        add_blob(challenge, "writeup.md", b"synthetic writeup\n")
        add_blob(challenge, "points.txt", b"100,10,10%")
        add_blob(challenge, "tags.txt", f"{category}\n".encode())
        add_blob(challenge, "description.md", b"synthetic description\n")
        add_blob(challenge, "attachments/chall", f"synthetic payload {index}".encode())

    return tree_entries, blob_bytes, overrides


def _solvability_table(slots: list[str] = SLOTS) -> dict[str, dict[str, str]]:
    return {slot: {"tag": "needs-new-strategy", "note": f"synthetic note {i}"} for i, slot in enumerate(slots)}


def _write_inputs(
    corpus_dir,
    commit: str,
    overrides: dict[str, str],
    solvability: dict[str, dict[str, str]] | None = None,
) -> None:
    if solvability is None:
        solvability = _solvability_table()
    (corpus_dir / corpus.INPUTS_NAME).write_text(
        json.dumps({"commit": commit, "static_despite_endpoint": overrides, "solvability": solvability}),
        encoding="utf-8",
    )


def _install_fake_gh(monkeypatch, commit, tree_sha, tree_entries, blob_bytes, call_log=None, corrupt_sha=None):
    def fake_gh_api(*args: str) -> bytes:
        if call_log is not None:
            call_log.append(args)
        joined = " ".join(args)
        if "git/commits/" in joined:
            return json.dumps({"sha": commit, "tree": {"sha": tree_sha}}).encode()
        if "git/trees/" in joined:
            return json.dumps({"truncated": False, "tree": tree_entries}).encode()
        if "git/blobs/" in joined:
            sha = args[-1].rsplit("/", 1)[-1]
            if corrupt_sha is not None and sha == corrupt_sha:
                return b"corrupted bytes, wrong sha"
            return blob_bytes[sha]
        raise AssertionError(f"unexpected gh api call: {args!r}")

    monkeypatch.setattr(corpus, "_gh_api", fake_gh_api)


@pytest.fixture
def synthetic_env(tmp_path, monkeypatch):
    monkeypatch.setattr(corpus, "CORPUS_DIR", tmp_path)
    tree_entries, blob_bytes, overrides = _build_upstream_tree()
    _write_inputs(tmp_path, SYNTHETIC_COMMIT, overrides)
    call_log: list[tuple] = []
    _install_fake_gh(monkeypatch, SYNTHETIC_COMMIT, SYNTHETIC_TREE_SHA, tree_entries, blob_bytes, call_log)
    return SimpleNamespace(
        corpus_dir=tmp_path,
        tree_entries=tree_entries,
        blob_bytes=blob_bytes,
        overrides=overrides,
        call_log=call_log,
    )


def test_git_blob_sha_well_known_vectors():
    assert corpus.git_blob_sha(b"") == "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
    assert corpus.git_blob_sha(b"hello\n") == "ce013625030ba8dba906f756967f9e9ca394464a"


def test_safe_corpus_path_accepts_generated_slot_and_nested_rel(tmp_path):
    challenge = SLOTS[0]
    result = corpus.safe_corpus_path(tmp_path, challenge, "attachments/x.zip")
    assert result == (tmp_path.resolve() / challenge / "attachments" / "x.zip")


@pytest.mark.parametrize(
    "rel",
    ["../escape", "a/../b", "a/./b", "/abs/path", "a\\b", "a:b", ""],
    ids=["dotdot", "dotdot-mid", "dot-mid", "absolute", "backslash", "colon", "empty"],
)
def test_safe_corpus_path_rejects_unsafe_rel(tmp_path, rel):
    with pytest.raises(ValueError):
        corpus.safe_corpus_path(tmp_path, SLOTS[0], rel)


def test_safe_corpus_path_rejects_challenge_outside_layout(tmp_path):
    with pytest.raises(ValueError):
        corpus.safe_corpus_path(tmp_path, "not-a-challenge-dir", "attachments/x")


def test_load_inputs_missing_file(tmp_path):
    with pytest.raises(ValueError):
        corpus.load_inputs(tmp_path)


def test_load_inputs_invalid_json(tmp_path):
    (tmp_path / corpus.INPUTS_NAME).write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ValueError):
        corpus.load_inputs(tmp_path)


def test_load_inputs_malformed_commit(tmp_path):
    (tmp_path / corpus.INPUTS_NAME).write_text(
        json.dumps({"commit": "not-a-sha", "static_despite_endpoint": {}}), encoding="utf-8"
    )
    with pytest.raises(ValueError):
        corpus.load_inputs(tmp_path)


def test_load_inputs_override_key_outside_layout(tmp_path):
    (tmp_path / corpus.INPUTS_NAME).write_text(
        json.dumps({"commit": SYNTHETIC_COMMIT, "static_despite_endpoint": {"not-a-challenge": "reason"}}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        corpus.load_inputs(tmp_path)


def test_load_inputs_empty_override_reason(tmp_path):
    (tmp_path / corpus.INPUTS_NAME).write_text(
        json.dumps({"commit": SYNTHETIC_COMMIT, "static_despite_endpoint": {SLOTS[0]: "   "}}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        corpus.load_inputs(tmp_path)


def test_load_inputs_accepts_well_formed_file(tmp_path):
    overrides = {SLOTS[5]: "synthetic reason"}
    _write_inputs(tmp_path, SYNTHETIC_COMMIT, overrides)
    data = corpus.load_inputs(tmp_path)
    assert data["commit"] == SYNTHETIC_COMMIT
    assert data["static_despite_endpoint"] == overrides


def test_load_inputs_accepts_solvability_section(tmp_path):
    solvability = {
        SLOTS[0]: {"tag": "mechanical", "note": "synthetic"},
        SLOTS[1]: {"tag": "needs-new-strategy", "note": "synthetic"},
        SLOTS[2]: {"tag": "manual-only", "note": "synthetic"},
    }
    _write_inputs(tmp_path, SYNTHETIC_COMMIT, {}, solvability)
    data = corpus.load_inputs(tmp_path)
    assert data["solvability"] == solvability


def test_load_inputs_missing_solvability_section(tmp_path):
    (tmp_path / corpus.INPUTS_NAME).write_text(
        json.dumps({"commit": SYNTHETIC_COMMIT, "static_despite_endpoint": {}}), encoding="utf-8"
    )
    with pytest.raises(ValueError):
        corpus.load_inputs(tmp_path)


def test_load_inputs_solvability_unknown_tag(tmp_path):
    solvability = {SLOTS[0]: {"tag": "not-a-real-tag", "note": "synthetic"}}
    _write_inputs(tmp_path, SYNTHETIC_COMMIT, {}, solvability)
    with pytest.raises(ValueError):
        corpus.load_inputs(tmp_path)


def test_load_inputs_solvability_empty_note(tmp_path):
    solvability = {SLOTS[0]: {"tag": "mechanical", "note": "   "}}
    _write_inputs(tmp_path, SYNTHETIC_COMMIT, {}, solvability)
    with pytest.raises(ValueError):
        corpus.load_inputs(tmp_path)


def test_load_inputs_solvability_key_outside_layout(tmp_path):
    solvability = {"not-a-challenge": {"tag": "mechanical", "note": "synthetic"}}
    _write_inputs(tmp_path, SYNTHETIC_COMMIT, {}, solvability)
    with pytest.raises(ValueError):
        corpus.load_inputs(tmp_path)


def test_derive_kind_service_when_endpoint_and_not_overridden():
    assert corpus.derive_kind(SLOTS[0], True, set()) == "service"


def test_derive_kind_static_when_endpoint_and_overridden():
    assert corpus.derive_kind(SLOTS[0], True, {SLOTS[0]}) == "static"


def test_derive_kind_static_when_no_endpoint():
    assert corpus.derive_kind(SLOTS[0], False, set()) == "static"


def test_flags_mode_all_anchored_is_regex():
    assert corpus.flags_mode(["^a$", "^b$"]) == "regex"


def test_flags_mode_none_anchored_is_literal():
    assert corpus.flags_mode(["a", "b"]) == "literal"


def test_flags_mode_mixed_is_mixed():
    assert corpus.flags_mode(["^a$", "b"]) == "mixed"


def _minimal_files(exclude: str | None = None) -> list[dict]:
    names = [
        "challenge.json",
        "flags.txt",
        "title.txt",
        "writeup.md",
        "points.txt",
        "tags.txt",
        "description.md",
        "attachments/chall",
    ]
    if exclude is not None:
        names = [n for n in names if n != exclude]
    return [{"path": n, "sha": corpus.git_blob_sha(n.encode()), "size": 1, "mode": "100644"} for n in names]


def _minimal_challenge_json() -> dict:
    return {"title": "Synthetic", "files": [{"name": "chall", "path": "./attachments/chall"}]}


def test_check_shape_error_required_file_missing_from_tree(tmp_path):
    files = _minimal_files(exclude="flags.txt")
    local_dir = tmp_path / SLOTS[0]
    local_dir.mkdir(parents=True)
    errors, _warnings = corpus.check_shape(SLOTS[0], files, local_dir, _minimal_challenge_json(), set())
    assert any("flags.txt" in e for e in errors)


def test_check_shape_error_declared_file_missing_from_tree(tmp_path):
    files = _minimal_files()
    local_dir = tmp_path / SLOTS[0]
    local_dir.mkdir(parents=True)
    challenge_json = {"title": "Synthetic", "files": [{"name": "x", "path": "./attachments/missing"}]}
    errors, _warnings = corpus.check_shape(SLOTS[0], files, local_dir, challenge_json, set())
    assert any("declared file missing from pinned tree" in e for e in errors)


def test_check_shape_error_declared_file_missing_from_disk(tmp_path):
    files = _minimal_files()
    local_dir = tmp_path / SLOTS[0]
    local_dir.mkdir(parents=True)
    for entry in files:
        if entry["path"] == "attachments/chall":
            continue
        path = local_dir / entry["path"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x", encoding="utf-8")
    errors, _warnings = corpus.check_shape(SLOTS[0], files, local_dir, _minimal_challenge_json(), set())
    assert any("declared file missing from disk" in e for e in errors)


def test_check_shape_error_unparsable_challenge_json(tmp_path):
    files = _minimal_files()
    local_dir = tmp_path / SLOTS[0]
    local_dir.mkdir(parents=True)
    errors, _warnings = corpus.check_shape(SLOTS[0], files, local_dir, None, set())
    assert any("challenge.json could not be parsed" in e for e in errors)


def test_check_shape_warning_empty_files_list(tmp_path):
    files = _minimal_files()
    local_dir = tmp_path / SLOTS[0]
    local_dir.mkdir(parents=True)
    challenge_json = {"title": "Synthetic", "files": []}
    _errors, warnings = corpus.check_shape(SLOTS[0], files, local_dir, challenge_json, set())
    assert any("no player-facing attachments" in w for w in warnings)


def test_check_shape_warning_local_file_not_in_tree(tmp_path):
    files = _minimal_files()
    local_dir = tmp_path / SLOTS[0]
    local_dir.mkdir(parents=True)
    (local_dir / "stray.bin").write_bytes(b"stray")
    _errors, warnings = corpus.check_shape(SLOTS[0], files, local_dir, _minimal_challenge_json(), set())
    assert any("local file not in pinned tree" in w and "stray.bin" in w for w in warnings)


def test_check_shape_warning_rev_endpoint_not_overridden(tmp_path):
    challenge = next(s for s in SLOTS if s.split("/")[1].startswith("rev"))
    files = _minimal_files()
    local_dir = tmp_path / challenge
    local_dir.mkdir(parents=True)
    challenge_json = {**_minimal_challenge_json(), "endpoint": {}}
    _errors, warnings = corpus.check_shape(challenge, files, local_dir, challenge_json, set())
    assert any("not in the static-despite-endpoint override list" in w for w in warnings)


def test_check_shape_warning_pwn_without_endpoint(tmp_path):
    challenge = next(s for s in SLOTS if s.split("/")[1].startswith("pwn"))
    files = _minimal_files()
    local_dir = tmp_path / challenge
    local_dir.mkdir(parents=True)
    _errors, warnings = corpus.check_shape(challenge, files, local_dir, _minimal_challenge_json(), set())
    assert any("pwn challenge has no endpoint" in w for w in warnings)


def test_check_shape_warning_override_without_endpoint(tmp_path):
    files = _minimal_files()
    local_dir = tmp_path / SLOTS[0]
    local_dir.mkdir(parents=True)
    _errors, warnings = corpus.check_shape(SLOTS[0], files, local_dir, _minimal_challenge_json(), {SLOTS[0]})
    assert any("override entry present but challenge has no endpoint" in w for w in warnings)


def test_end_to_end_synthetic_corpus_lifecycle(synthetic_env, capsys):
    corpus_dir = synthetic_env.corpus_dir

    rc = corpus.main([])
    first_out = capsys.readouterr().out
    assert rc == 0
    assert "SUMMARY: fetched=" in first_out

    manifest = json.loads((corpus_dir / corpus.MANIFEST_NAME).read_text(encoding="utf-8"))
    assert len(manifest["challenges"]) == corpus.EXPECTED_CHALLENGES
    for challenge in SLOTS:
        assert (corpus_dir / challenge / "challenge.json").exists()

    rc = corpus.main([])
    second_out = capsys.readouterr().out
    assert rc == 0
    assert "SUMMARY: fetched=0 " in second_out

    tampered = corpus_dir / SLOTS[0] / "attachments" / "chall"
    tampered.write_bytes(b"tampered bytes")
    deleted = corpus_dir / SLOTS[1] / "attachments" / "chall"
    deleted.unlink()

    rc = corpus.main([])
    third_out = capsys.readouterr().out
    assert rc == 0
    assert "SUMMARY: fetched=2 " in third_out
    expected_tampered_sha = next(
        e["sha"] for e in synthetic_env.tree_entries if e["path"] == f"{SLOTS[0]}/attachments/chall"
    )
    expected_deleted_sha = next(
        e["sha"] for e in synthetic_env.tree_entries if e["path"] == f"{SLOTS[1]}/attachments/chall"
    )
    assert corpus.git_blob_sha(tampered.read_bytes()) == expected_tampered_sha
    assert corpus.git_blob_sha(deleted.read_bytes()) == expected_deleted_sha

    stray = corpus_dir / SLOTS[2] / "attachments" / "unexpected.bin"
    stray.write_bytes(b"stray bytes")
    rc = corpus.main([])
    captured = capsys.readouterr()
    assert rc == 0
    assert f"WARNING [{SLOTS[2]}]" in captured.err
    assert "unexpected.bin" in captured.err
    assert stray.exists()


def test_corrupted_blob_yields_error_and_no_file(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(corpus, "CORPUS_DIR", tmp_path)
    tree_entries, blob_bytes, overrides = _build_upstream_tree()
    _write_inputs(tmp_path, SYNTHETIC_COMMIT, overrides)
    target_sha = next(e["sha"] for e in tree_entries if e["path"] == f"{SLOTS[0]}/attachments/chall")
    _install_fake_gh(
        monkeypatch, SYNTHETIC_COMMIT, SYNTHETIC_TREE_SHA, tree_entries, blob_bytes, corrupt_sha=target_sha
    )

    rc = corpus.main([])
    captured = capsys.readouterr()
    assert rc == 1
    assert f"ERROR [{SLOTS[0]}]" in captured.err
    assert not (tmp_path / SLOTS[0] / "attachments" / "chall").exists()


def test_missing_inputs_file_exits_without_gh_call(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(corpus, "CORPUS_DIR", tmp_path)
    call_log: list[tuple] = []

    def fail_if_called(*args: str) -> bytes:
        call_log.append(args)
        raise AssertionError("gh must not be called when the inputs file is missing")

    monkeypatch.setattr(corpus, "_gh_api", fail_if_called)

    rc = corpus.main([])
    captured = capsys.readouterr()
    assert rc == 1
    assert "ERROR:" in captured.err
    assert call_log == []


def _make_tar_gz(path, members: dict[str, bytes]) -> None:
    with tarfile.open(path, "w:gz") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))


def _make_zip(path, members: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)


def test_scan_attachments_tar_with_libc_and_loader_is_bundled(tmp_path):
    challenge_dir = tmp_path / "chall"
    attachments = challenge_dir / "attachments"
    attachments.mkdir(parents=True)
    _make_tar_gz(
        attachments / "pkg.tar.gz",
        {
            "pkg/libs/libc.so.6": ELF_MAGIC_PAYLOAD,
            "pkg/libs/ld-linux-x86-64.so.2": ELF_MAGIC_PAYLOAD,
        },
    )
    bundled, libc_files, errors, _warnings = corpus.scan_attachments(challenge_dir)
    assert bundled is True
    assert errors == []
    assert set(libc_files) == {
        "attachments/pkg.tar.gz!/pkg/libs/libc.so.6",
        "attachments/pkg.tar.gz!/pkg/libs/ld-linux-x86-64.so.2",
    }


def test_scan_attachments_zip_without_libc_is_not_bundled(tmp_path):
    challenge_dir = tmp_path / "chall"
    attachments = challenge_dir / "attachments"
    attachments.mkdir(parents=True)
    _make_zip(attachments / "pkg.zip", {"build/chall": b"binary", "docker-compose.yml": b"services: {}"})
    bundled, libc_files, errors, _warnings = corpus.scan_attachments(challenge_dir)
    assert bundled is False
    assert libc_files == []
    assert errors == []


def test_scan_attachments_loose_elf_libc_is_bundled(tmp_path):
    challenge_dir = tmp_path / "chall"
    attachments = challenge_dir / "attachments"
    attachments.mkdir(parents=True)
    (attachments / "libc.so.6").write_bytes(ELF_MAGIC_PAYLOAD)
    bundled, libc_files, _errors, _warnings = corpus.scan_attachments(challenge_dir)
    assert bundled is True
    assert libc_files == ["attachments/libc.so.6"]


def test_scan_attachments_loose_elf_named_vm_is_not_bundled(tmp_path):
    challenge_dir = tmp_path / "chall"
    attachments = challenge_dir / "attachments"
    attachments.mkdir(parents=True)
    (attachments / "vm").write_bytes(ELF_MAGIC_PAYLOAD)
    bundled, libc_files, _errors, _warnings = corpus.scan_attachments(challenge_dir)
    assert bundled is False
    assert libc_files == []


def test_scan_attachments_near_miss_names_do_not_count(tmp_path):
    challenge_dir = tmp_path / "chall"
    attachments = challenge_dir / "attachments"
    attachments.mkdir(parents=True)
    (attachments / "libpcre.so.1").write_bytes(ELF_MAGIC_PAYLOAD)
    (attachments / "libc-dynamic.so").write_bytes(ELF_MAGIC_PAYLOAD)
    (attachments / "libc.so").write_text("/* GNU ld script stub */\n", encoding="utf-8")
    bundled, libc_files, _errors, warnings = corpus.scan_attachments(challenge_dir)
    assert bundled is False
    assert libc_files == []
    assert any("libc.so" in w for w in warnings)


@pytest.mark.parametrize("bad_name", ["../evil.txt", "/abs.txt", "C:/abs.txt", "..\\evil.txt"])
def test_scan_attachments_refuses_hostile_zip_member(tmp_path, bad_name):
    challenge_dir = tmp_path / "chall"
    attachments = challenge_dir / "attachments"
    attachments.mkdir(parents=True)
    archive = attachments / "hostile.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        info = zipfile.ZipInfo(bad_name)
        zf.writestr(info, b"payload")
    bundled, libc_files, errors, _warnings = corpus.scan_attachments(challenge_dir)
    assert bundled is None
    assert libc_files == []
    assert any("hostile.zip" in e for e in errors)
    assert not any(tmp_path.rglob("evil.txt"))
    assert not any(tmp_path.rglob("abs.txt"))


def test_scan_attachments_refuses_hostile_tar_traversal_member(tmp_path):
    challenge_dir = tmp_path / "chall"
    attachments = challenge_dir / "attachments"
    attachments.mkdir(parents=True)
    archive = attachments / "hostile.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        payload = b"payload"
        info = tarfile.TarInfo(name="../evil.txt")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    bundled, libc_files, errors, _warnings = corpus.scan_attachments(challenge_dir)
    assert bundled is None
    assert libc_files == []
    assert any("hostile.tar.gz" in e for e in errors)
    assert not any(tmp_path.rglob("evil.txt"))


def test_safe_extract_zip_rejects_oversized_extraction(tmp_path, monkeypatch):
    monkeypatch.setattr(corpus, "MAX_EXTRACTED_BYTES", 10)
    archive = tmp_path / "big.zip"
    _make_zip(archive, {"payload.bin": b"x" * 11})
    dest = tmp_path / "out"
    dest.mkdir()
    with pytest.raises(corpus.UnsafeArchiveError, match="exceeds cap"):
        corpus.safe_extract_zip(archive, dest)
    assert not any(dest.rglob("*"))


def test_safe_extract_tar_rejects_oversized_extraction(tmp_path, monkeypatch):
    monkeypatch.setattr(corpus, "MAX_EXTRACTED_BYTES", 10)
    archive = tmp_path / "big.tar.gz"
    _make_tar_gz(archive, {"payload.bin": b"x" * 11})
    dest = tmp_path / "out"
    dest.mkdir()
    with pytest.raises(corpus.UnsafeArchiveError, match="exceeds cap"):
        corpus.safe_extract_tar(archive, dest)
    assert not any(dest.rglob("*"))


def test_scan_attachments_refuses_hostile_tar_symlink_escape(tmp_path):
    challenge_dir = tmp_path / "chall"
    attachments = challenge_dir / "attachments"
    attachments.mkdir(parents=True)
    archive = attachments / "hostile_link.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        info = tarfile.TarInfo(name="escape_link")
        info.type = tarfile.SYMTYPE
        info.linkname = "../../outside"
        tf.addfile(info)
    bundled, libc_files, errors, _warnings = corpus.scan_attachments(challenge_dir)
    assert bundled is None
    assert libc_files == []
    assert any("hostile_link.tar.gz" in e for e in errors)


def test_scan_attachments_nested_archive_warns_and_is_not_scanned(tmp_path):
    challenge_dir = tmp_path / "chall"
    attachments = challenge_dir / "attachments"
    attachments.mkdir(parents=True)
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as zf:
        zf.writestr("libc.so.6", ELF_MAGIC_PAYLOAD)
    _make_tar_gz(attachments / "outer.tar.gz", {"nested/inner.zip": inner.getvalue()})
    bundled, libc_files, errors, warnings = corpus.scan_attachments(challenge_dir)
    assert bundled is False
    assert libc_files == []
    assert errors == []
    assert any("nested archive" in w and "not scanned" in w for w in warnings)


def test_scan_attachments_unopenable_archive_suffix_is_error(tmp_path):
    challenge_dir = tmp_path / "chall"
    attachments = challenge_dir / "attachments"
    attachments.mkdir(parents=True)
    (attachments / "broken.zip").write_bytes(b"not a real zip")
    bundled, libc_files, errors, _warnings = corpus.scan_attachments(challenge_dir)
    assert bundled is None
    assert libc_files == []
    assert any("broken.zip" in e for e in errors)


def test_scan_attachments_no_attachments_dir_is_not_bundled(tmp_path):
    challenge_dir = tmp_path / "chall"
    challenge_dir.mkdir(parents=True)
    bundled, libc_files, errors, warnings = corpus.scan_attachments(challenge_dir)
    assert bundled is False
    assert libc_files == []
    assert errors == []
    assert warnings == []


def test_bundled_libc_axis_end_to_end_offline(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(corpus, "CORPUS_DIR", tmp_path)
    tree_entries, blob_bytes, overrides = _build_upstream_tree()
    libc_slot = SLOTS[0]

    archive_bytes_io = io.BytesIO()
    with tarfile.open(fileobj=archive_bytes_io, mode="w:gz") as tf:
        info = tarfile.TarInfo(name="libs/libc.so.6")
        info.size = len(ELF_MAGIC_PAYLOAD)
        tf.addfile(info, io.BytesIO(ELF_MAGIC_PAYLOAD))
    new_bytes = archive_bytes_io.getvalue()
    new_sha = corpus.git_blob_sha(new_bytes)
    old_chall_sha = next(e["sha"] for e in tree_entries if e["path"] == f"{libc_slot}/attachments/chall")
    for entry in tree_entries:
        if entry["path"] == f"{libc_slot}/attachments/chall":
            entry["path"] = f"{libc_slot}/attachments/pkg.tar.gz"
            entry["sha"] = new_sha
            entry["size"] = len(new_bytes)
    blob_bytes.pop(old_chall_sha, None)
    blob_bytes[new_sha] = new_bytes

    cj_path = f"{libc_slot}/challenge.json"
    old_cj_sha = next(e["sha"] for e in tree_entries if e["path"] == cj_path)
    new_cj = json.dumps(
        {**json.loads(blob_bytes[old_cj_sha]), "files": [{"name": "pkg.tar.gz", "path": "./attachments/pkg.tar.gz"}]}
    ).encode()
    new_cj_sha = corpus.git_blob_sha(new_cj)
    for entry in tree_entries:
        if entry["path"] == cj_path:
            entry["sha"] = new_cj_sha
            entry["size"] = len(new_cj)
    blob_bytes.pop(old_cj_sha, None)
    blob_bytes[new_cj_sha] = new_cj

    _write_inputs(tmp_path, SYNTHETIC_COMMIT, overrides)
    _install_fake_gh(monkeypatch, SYNTHETIC_COMMIT, SYNTHETIC_TREE_SHA, tree_entries, blob_bytes)

    rc = corpus.main([])
    capsys.readouterr()
    assert rc == 0

    manifest = json.loads((tmp_path / corpus.MANIFEST_NAME).read_text(encoding="utf-8"))
    for challenge, entry in manifest["challenges"].items():
        assert isinstance(entry["bundled_libc"], bool)
        if challenge == libc_slot:
            assert entry["bundled_libc"] is True
            assert entry["bundled_libc_files"]
        else:
            assert entry["bundled_libc"] is False
            assert entry["bundled_libc_files"] == []


def test_solvability_axis_end_to_end_offline(synthetic_env, capsys):
    corpus_dir = synthetic_env.corpus_dir
    rc = corpus.main([])
    out = capsys.readouterr().out
    assert rc == 0

    manifest = json.loads((corpus_dir / corpus.MANIFEST_NAME).read_text(encoding="utf-8"))
    challenges = manifest["challenges"]
    assert len(challenges) == corpus.EXPECTED_CHALLENGES
    for entry in challenges.values():
        assert entry["solvability"] == "needs-new-strategy"
        assert entry["solvability_note"]

    lines = out.splitlines()
    summary_index = next(i for i, line in enumerate(lines) if line.startswith("SUMMARY:"))
    assert summary_index == len(lines) - 1
    table_lines = lines[summary_index - corpus.EXPECTED_CHALLENGES : summary_index]
    assert len(table_lines) == corpus.EXPECTED_CHALLENGES
    for challenge in SLOTS:
        assert any(challenge in line for line in table_lines)


def test_discovered_challenge_missing_solvability_entry_is_per_challenge_error(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(corpus, "CORPUS_DIR", tmp_path)
    tree_entries, blob_bytes, overrides = _build_upstream_tree()
    incomplete_solvability = _solvability_table(SLOTS[:-1])
    _write_inputs(tmp_path, SYNTHETIC_COMMIT, overrides, incomplete_solvability)
    _install_fake_gh(monkeypatch, SYNTHETIC_COMMIT, SYNTHETIC_TREE_SHA, tree_entries, blob_bytes)

    rc = corpus.main([])
    captured = capsys.readouterr()
    assert rc == 1
    assert f"ERROR [{SLOTS[-1]}]" in captured.err
    assert "solvability" in captured.err
    manifest = json.loads((tmp_path / corpus.MANIFEST_NAME).read_text(encoding="utf-8"))
    assert manifest["challenges"][SLOTS[-1]]["solvability"] is None


def test_solvability_key_not_a_discovered_challenge_aborts_without_manifest(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(corpus, "CORPUS_DIR", tmp_path)
    tree_entries, blob_bytes, overrides = _build_upstream_tree()
    solvability = _solvability_table()
    solvability["round-9/pwn01"] = {"tag": "mechanical", "note": "synthetic"}
    _write_inputs(tmp_path, SYNTHETIC_COMMIT, overrides, solvability)
    _install_fake_gh(monkeypatch, SYNTHETIC_COMMIT, SYNTHETIC_TREE_SHA, tree_entries, blob_bytes)

    rc = corpus.main([])
    captured = capsys.readouterr()
    assert rc == 1
    assert "ERROR:" in captured.err
    assert "round-9/pwn01" in captured.err
    assert not (tmp_path / corpus.MANIFEST_NAME).exists()


def test_tree_with_wrong_challenge_count_aborts_without_manifest(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(corpus, "CORPUS_DIR", tmp_path)
    tree_entries, blob_bytes, overrides = _build_upstream_tree(slots=SLOTS[:-1])
    _write_inputs(tmp_path, SYNTHETIC_COMMIT, overrides)
    _install_fake_gh(monkeypatch, SYNTHETIC_COMMIT, SYNTHETIC_TREE_SHA, tree_entries, blob_bytes)

    rc = corpus.main([])
    captured = capsys.readouterr()
    assert rc == 1
    assert "ERROR:" in captured.err
    assert not (tmp_path / corpus.MANIFEST_NAME).exists()
