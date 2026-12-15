#!/usr/bin/env python

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path, PureWindowsPath

UPSTREAM = "ECSC2024/openECSC-2024"
CORPUS_DIR = Path(__file__).resolve().parents[1] / "benchmarks" / "openecsc2024"
INPUTS_NAME = ".corpus-inputs.json"
MANIFEST_NAME = ".corpus-manifest.json"
SCHEMA_VERSION = 1
EXPECTED_CHALLENGES = 24

_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_CHALLENGE_DIR_RE = re.compile(r"^round-[1-4]/(?:pwn|rev)0[1-3]$")
_CHALLENGE_FILE_RE = re.compile(r"^(round-[1-4]/(?:pwn|rev)0[1-3])/(.+)$")

SOLVABILITY_TAGS = ("mechanical", "needs-new-strategy", "manual-only")


def _category(challenge: str) -> str:
    return challenge.split("/")[1][:3]


def load_inputs(corpus_dir: Path) -> dict:
    path = corpus_dir / INPUTS_NAME
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"missing or unreadable inputs file: {path} ({exc})") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in {path}: {exc}") from exc

    commit = data.get("commit")
    if not isinstance(commit, str) or not _SHA_RE.match(commit):
        raise ValueError(f"'commit' in {path} must be a 40-char lowercase hex sha, got {commit!r}")

    overrides = data.get("static_despite_endpoint")
    if not isinstance(overrides, dict):
        raise ValueError(f"'static_despite_endpoint' in {path} must be an object, got {overrides!r}")
    for key, reason in overrides.items():
        if not _CHALLENGE_DIR_RE.match(key):
            raise ValueError(
                f"'static_despite_endpoint' key {key!r} in {path} is not a round-N/{{pwn,rev}}0N challenge path"
            )
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError(f"'static_despite_endpoint' entry {key!r} in {path} has an empty reason")

    solvability = data.get("solvability")
    if not isinstance(solvability, dict):
        raise ValueError(f"'solvability' in {path} must be an object, got {solvability!r}")
    for key, entry in solvability.items():
        if not _CHALLENGE_DIR_RE.match(key):
            raise ValueError(f"'solvability' key {key!r} in {path} is not a round-N/{{pwn,rev}}0N challenge path")
        if not isinstance(entry, dict):
            raise ValueError(f"'solvability' entry for {key!r} in {path} must be an object, got {entry!r}")
        if entry.get("tag") not in SOLVABILITY_TAGS:
            raise ValueError(f"'solvability' entry for {key!r} in {path} has unknown tag {entry.get('tag')!r}")
        note = entry.get("note")
        if not isinstance(note, str) or not note.strip():
            raise ValueError(f"'solvability' entry for {key!r} in {path} has an empty note")

    return data


class GhError(RuntimeError):
    pass


def _gh_api(*args: str) -> bytes:
    gh = shutil.which("gh")
    if gh is None:
        raise GhError("gh CLI not found on PATH; install GitHub CLI and run `gh auth login`")
    try:
        result = subprocess.run([gh, "api", *args], capture_output=True, timeout=600)
    except subprocess.TimeoutExpired as exc:
        raise GhError(f"gh api timed out after 600s: {args!r}") from exc
    if result.returncode != 0:
        stderr = result.stderr.decode(errors="replace")
        raise GhError(f"gh api failed ({args!r}): {stderr.strip()}")
    return result.stdout


def resolve_pinned_tree(commit: str) -> tuple[str, list[dict]]:
    commit_data = json.loads(_gh_api(f"repos/{UPSTREAM}/git/commits/{commit}"))
    if commit_data.get("sha") != commit:
        raise ValueError(f"commit API response sha {commit_data.get('sha')!r} does not match pinned {commit!r}")
    tree_sha = commit_data.get("tree", {}).get("sha", "")
    if not _SHA_RE.match(tree_sha):
        raise ValueError(f"malformed tree sha in commit response: {tree_sha!r}")

    tree_data = json.loads(_gh_api(f"repos/{UPSTREAM}/git/trees/{tree_sha}?recursive=1"))
    if tree_data.get("truncated"):
        raise ValueError("tree listing was truncated by the API; corpus cannot be verified complete")
    return tree_sha, tree_data.get("tree", [])


def group_challenge_files(entries: list[dict]) -> dict[str, list[dict]]:
    challenge_names = {
        entry["path"]
        for entry in entries
        if entry.get("type") == "tree" and _CHALLENGE_DIR_RE.match(entry.get("path", ""))
    }
    if len(challenge_names) != EXPECTED_CHALLENGES:
        raise ValueError(f"expected {EXPECTED_CHALLENGES} challenge directories, found {len(challenge_names)}")

    grouped: dict[str, list[dict]] = {name: [] for name in sorted(challenge_names)}
    for entry in entries:
        match = _CHALLENGE_FILE_RE.match(entry.get("path", ""))
        if match is None or match.group(1) not in challenge_names:
            continue
        challenge, rel = match.group(1), match.group(2)
        entry_type = entry.get("type")
        if entry_type == "tree":
            continue
        if entry_type != "blob":
            raise ValueError(f"unexpected entry type {entry_type!r} under challenge dir {challenge}: {rel}")
        sha = entry.get("sha", "")
        if not _SHA_RE.match(sha):
            raise ValueError(f"malformed blob sha for {challenge}/{rel}: {sha!r}")
        grouped[challenge].append(
            {"path": rel, "sha": sha, "size": entry.get("size", 0), "mode": entry.get("mode", "")}
        )

    return grouped


def safe_corpus_path(root: Path, challenge: str, rel: str) -> Path:
    if not _CHALLENGE_DIR_RE.match(challenge):
        raise ValueError(f"challenge outside the expected layout: {challenge!r}")
    if not rel or rel.startswith("/") or "\\" in rel or ":" in rel or "\x00" in rel:
        raise ValueError(f"unsafe relative path for {challenge}: {rel!r}")
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"unsafe relative path for {challenge}: {rel!r}")

    root_resolved = root.resolve()
    candidate = (root_resolved / challenge / rel).resolve()
    if candidate != root_resolved and root_resolved not in candidate.parents:
        raise ValueError(f"path escapes corpus root: {challenge}/{rel}")
    return candidate


def git_blob_sha(data: bytes) -> str:
    header = f"blob {len(data)}\0".encode()
    return hashlib.sha1(header + data, usedforsecurity=False).hexdigest()


class UnsafeArchiveError(ValueError):
    pass


_LIBC_NAME_RE = re.compile(
    r"^(libc(-\d[\d.]*|\.musl-[\w.-]+)?|ld(-linux[\w.-]*|-musl-[\w.-]+|-\d[\d.]*)?|ld64)\.so(\.\d+)*$"
)
_ARCHIVE_SUFFIXES = (
    ".zip",
    ".tar",
    ".tar.gz",
    ".tgz",
    ".tar.xz",
    ".txz",
    ".tar.bz2",
    ".gz",
    ".xz",
    ".bz2",
    ".7z",
    ".rar",
)


MAX_EXTRACTED_BYTES = 500 * 1024 * 1024


def safe_extract_tar(archive: Path, dest: Path) -> None:
    try:
        with tarfile.open(archive) as tf:
            members = tf.getmembers()
            total_size = sum(member.size for member in members)
            if total_size > MAX_EXTRACTED_BYTES:
                raise UnsafeArchiveError(
                    f"{archive.name}: extracted size {total_size} exceeds cap of {MAX_EXTRACTED_BYTES} bytes"
                )
            tf.extractall(dest, filter="data")
    except tarfile.FilterError as exc:
        raise UnsafeArchiveError(f"{archive.name}: refused unsafe member: {exc}") from exc


def safe_extract_zip(archive: Path, dest: Path) -> None:
    dest_resolved = dest.resolve()
    with zipfile.ZipFile(archive) as zf:
        members = zf.infolist()
        total_size = 0
        for member in members:
            name = member.filename
            if name.startswith("/") or name.startswith("\\"):
                raise UnsafeArchiveError(f"{archive.name}: unsafe member path: {name!r}")
            if PureWindowsPath(name).drive or ":" in name:
                raise UnsafeArchiveError(f"{archive.name}: unsafe member path: {name!r}")
            if any(part == ".." for part in re.split(r"[/\\]", name)):
                raise UnsafeArchiveError(f"{archive.name}: unsafe member path: {name!r}")
            candidate = (dest_resolved / name).resolve()
            if candidate != dest_resolved and dest_resolved not in candidate.parents:
                raise UnsafeArchiveError(f"{archive.name}: member escapes destination: {name!r}")
            total_size += member.file_size
        if total_size > MAX_EXTRACTED_BYTES:
            raise UnsafeArchiveError(
                f"{archive.name}: extracted size {total_size} exceeds cap of {MAX_EXTRACTED_BYTES} bytes"
            )
        for member in members:
            zf.extract(member, dest)


def _record_from_fs(path: Path, display_path: str, libc_files: list[str], warnings: list[str]) -> None:
    if path.is_symlink() or not path.is_file():
        return
    if path.name.lower().endswith(_ARCHIVE_SUFFIXES):
        warnings.append(f"nested archive {display_path} not scanned")
        return
    if not _LIBC_NAME_RE.match(path.name):
        return
    with path.open("rb") as fh:
        head = fh.read(4)
    if head == b"\x7fELF":
        libc_files.append(display_path)
    else:
        warnings.append(f"{display_path}: matches libc/loader naming but is not an ELF file")


def scan_attachments(challenge_dir: Path) -> tuple[bool | None, list[str], list[str], list[str]]:
    attachments_dir = challenge_dir / "attachments"
    libc_files: list[str] = []
    errors: list[str] = []
    warnings: list[str] = []
    any_failed = False

    if attachments_dir.is_dir():
        for entry in sorted(attachments_dir.iterdir()):
            if entry.is_symlink() or not entry.is_file():
                continue
            is_zip = zipfile.is_zipfile(entry)
            is_tar = (not is_zip) and tarfile.is_tarfile(entry)
            if is_zip or is_tar:
                try:
                    with tempfile.TemporaryDirectory(prefix="corpus-scan-", ignore_cleanup_errors=True) as tmp:
                        tmp_path = Path(tmp)
                        if is_zip:
                            safe_extract_zip(entry, tmp_path)
                        else:
                            safe_extract_tar(entry, tmp_path)
                        for member_path in sorted(tmp_path.rglob("*")):
                            rel = member_path.relative_to(tmp_path).as_posix()
                            _record_from_fs(member_path, f"attachments/{entry.name}!/{rel}", libc_files, warnings)
                except (UnsafeArchiveError, tarfile.TarError, zipfile.BadZipFile, OSError) as exc:
                    errors.append(f"{entry.name}: {exc}")
                    any_failed = True
            elif entry.name.lower().endswith(_ARCHIVE_SUFFIXES):
                errors.append(f"{entry.name}: not a readable archive")
                any_failed = True
            else:
                _record_from_fs(entry, f"attachments/{entry.name}", libc_files, warnings)

    bundled_libc: bool | None
    if any_failed:
        bundled_libc = None
    else:
        bundled_libc = any(Path(p.rsplit("!/", 1)[-1]).name.startswith("libc") for p in libc_files)
    return bundled_libc, sorted(libc_files), errors, warnings


def fetch_blob(sha: str) -> bytes:
    last_error: Exception | None = None
    for _ in range(2):
        try:
            data = _gh_api("-H", "Accept: application/vnd.github.raw+json", f"repos/{UPSTREAM}/git/blobs/{sha}")
        except GhError as exc:
            last_error = exc
            continue
        if git_blob_sha(data) == sha:
            return data
        last_error = GhError(f"blob {sha}: downloaded bytes hash to a different sha")
    assert last_error is not None
    raise last_error


def sync_file(root: Path, challenge: str, entry: dict) -> bool:
    target = safe_corpus_path(root, challenge, entry["path"])
    if target.exists() and git_blob_sha(target.read_bytes()) == entry["sha"]:
        return False

    data = fetch_blob(entry["sha"])
    target.parent.mkdir(parents=True, exist_ok=True)
    part = target.with_name(target.name + ".part")
    try:
        part.write_bytes(data)
        os.replace(part, target)
    finally:
        if part.exists():
            part.unlink()
    # git tree mode 100755 marks executables; the corpus must land runnable or
    # every exec-based strategy (run_target, socat serve, setarch measure) dies
    # with Permission denied before it starts.
    if entry.get("mode") == "100755":
        target.chmod(0o755)
    return True


def derive_kind(challenge: str, has_endpoint: bool, static_despite_endpoint: set[str]) -> str:
    if has_endpoint and challenge not in static_despite_endpoint:
        return "service"
    return "static"


def flags_mode(lines: list[str]) -> str:
    if all(line.startswith("^") and line.endswith("$") for line in lines):
        return "regex"
    if not any(line.startswith("^") for line in lines):
        return "literal"
    return "mixed"


_REQUIRED_FILES = ("challenge.json", "flags.txt", "title.txt", "writeup.md", "points.txt", "tags.txt", "description.md")


def check_shape(
    challenge: str,
    tree_files: list[dict],
    local_dir: Path,
    challenge_json: dict | None,
    static_despite_endpoint: set[str],
) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []

    tree_rel_paths = {entry["path"] for entry in tree_files}

    for name in _REQUIRED_FILES:
        if name not in tree_rel_paths:
            errors.append(f"required file missing from pinned tree: {name}")

    if challenge_json is None:
        errors.append("challenge.json could not be parsed")
    else:
        declared_files = challenge_json.get("files") or []
        if not declared_files:
            warnings.append("challenge.json declares no player-facing attachments")
        for file_entry in declared_files:
            raw_path = file_entry.get("path", "")
            norm = raw_path[2:] if raw_path.startswith("./") else raw_path
            if norm not in tree_rel_paths:
                errors.append(f"declared file missing from pinned tree: {norm}")
            elif not (local_dir / norm).exists():
                errors.append(f"declared file missing from disk: {norm}")

        has_endpoint = "endpoint" in challenge_json
        category = _category(challenge)
        if has_endpoint and category == "rev" and challenge not in static_despite_endpoint:
            warnings.append("rev challenge has an endpoint but is not in the static-despite-endpoint override list")
        if category == "pwn" and not has_endpoint:
            warnings.append("pwn challenge has no endpoint")

    if challenge in static_despite_endpoint and not (challenge_json and "endpoint" in challenge_json):
        warnings.append("override entry present but challenge has no endpoint")

    if local_dir.exists():
        for path in sorted(local_dir.rglob("*")):
            if path.is_dir():
                continue
            rel = path.relative_to(local_dir).as_posix()
            if rel not in tree_rel_paths:
                warnings.append(f"local file not in pinned tree: {rel} (drift: delete it or re-pin)")

    return errors, warnings


def _write_manifest(corpus_dir: Path, manifest: dict) -> None:
    path = corpus_dir / MANIFEST_NAME
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def print_classification_table(challenges: dict[str, dict]) -> None:
    rows = []
    for challenge in sorted(challenges):
        entry = challenges[challenge]
        libc = "?" if entry["bundled_libc"] is None else ("yes" if entry["bundled_libc"] else "no")
        rows.append(
            (
                challenge,
                entry["kind"],
                entry["solvability"] or "?",
                libc,
                "yes" if entry["has_endpoint"] else "no",
                entry["title"],
            )
        )
    widths = [max(len(row[i]) for row in rows) for i in range(5)] if rows else []
    for row in rows:
        fixed = "  ".join(cell.ljust(width) for cell, width in zip(row[:5], widths, strict=True))
        print(f"{fixed}  {row[5]}", flush=True)


def main(argv: list[str] | None = None) -> int:
    sys.stdout.reconfigure(errors="backslashreplace")
    sys.stderr.reconfigure(errors="backslashreplace")

    parser = argparse.ArgumentParser(
        description=f"Fetch and verify the pinned corpus mirror described in {INPUTS_NAME}."
    )
    parser.parse_args(argv)

    corpus_dir = CORPUS_DIR

    try:
        inputs = load_inputs(corpus_dir)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return 1

    commit = inputs["commit"]
    static_despite_endpoint = set(inputs["static_despite_endpoint"])
    solvability = inputs["solvability"]

    try:
        tree_sha, entries = resolve_pinned_tree(commit)
    except (GhError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return 1

    try:
        grouped = group_challenge_files(entries)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return 1

    stale_solvability_keys = sorted(set(solvability) - set(grouped))
    if stale_solvability_keys:
        print(
            f"ERROR: 'solvability' has entries for unknown challenges: {stale_solvability_keys}",
            file=sys.stderr,
            flush=True,
        )
        return 1

    challenges: dict[str, dict] = {}
    total_fetched = total_verified = total_bytes = total_errors = total_warnings = 0

    for challenge in sorted(grouped):
        files = sorted(grouped[challenge], key=lambda entry: entry["path"])
        errors: list[str] = []
        warnings: list[str] = []
        fetched = verified = downloaded_bytes = 0

        for entry in files:
            try:
                did_fetch = sync_file(corpus_dir, challenge, entry)
            except Exception as exc:
                errors.append(f"fetch failed for {entry['path']}: {exc}")
                continue
            if did_fetch:
                fetched += 1
                downloaded_bytes += entry["size"]
            else:
                verified += 1

        local_dir = corpus_dir / challenge
        challenge_json: dict | None = None
        try:
            challenge_json = json.loads((local_dir / "challenge.json").read_bytes())
        except Exception as exc:
            errors.append(f"could not parse challenge.json: {exc}")

        title = ""
        if challenge_json is not None and challenge_json.get("title"):
            title = str(challenge_json["title"])
        else:
            try:
                title = (local_dir / "title.txt").read_text(encoding="utf-8").strip()
            except OSError as exc:
                errors.append(f"could not read title.txt: {exc}")

        points = ""
        try:
            points = (local_dir / "points.txt").read_text(encoding="utf-8").strip()
        except OSError as exc:
            errors.append(f"could not read points.txt: {exc}")

        has_endpoint = bool(challenge_json and "endpoint" in challenge_json)
        kind = derive_kind(challenge, has_endpoint, static_despite_endpoint)

        flag_mode = "literal"
        flag_line_count = 0
        try:
            flag_lines = [
                line for line in (local_dir / "flags.txt").read_text(encoding="utf-8").splitlines() if line.strip()
            ]
            flag_line_count = len(flag_lines)
            flag_mode = flags_mode(flag_lines)
        except OSError as exc:
            errors.append(f"could not read flags.txt: {exc}")

        shape_errors, shape_warnings = check_shape(challenge, files, local_dir, challenge_json, static_despite_endpoint)
        errors.extend(shape_errors)
        warnings.extend(shape_warnings)

        bundled_libc, bundled_libc_files, scan_errors, scan_warnings = scan_attachments(local_dir)
        errors.extend(scan_errors)
        warnings.extend(scan_warnings)

        solvability_entry = solvability.get(challenge)
        if solvability_entry is None:
            errors.append(f"no 'solvability' entry for this challenge in {INPUTS_NAME}")
            solvability_tag: str | None = None
            solvability_note = ""
        else:
            solvability_tag = solvability_entry["tag"]
            solvability_note = solvability_entry["note"]

        for error in errors:
            print(f"ERROR [{challenge}]: {error}", file=sys.stderr, flush=True)
        for warning in warnings:
            print(f"WARNING [{challenge}]: {warning}", file=sys.stderr, flush=True)
        print(f"{challenge}  fetched={fetched} verified={verified}  kind={kind}  {title}", flush=True)

        challenges[challenge] = {
            "round": int(challenge.split("/")[0].split("-")[1]),
            "category": _category(challenge),
            "title": title,
            "points": points,
            "has_endpoint": has_endpoint,
            "kind": kind,
            "flags_mode": flag_mode,
            "flag_line_count": flag_line_count,
            "files": files,
            "bundled_libc": bundled_libc,
            "bundled_libc_files": bundled_libc_files,
            "solvability": solvability_tag,
            "solvability_note": solvability_note,
            "errors": errors,
            "warnings": warnings,
        }
        total_fetched += fetched
        total_verified += verified
        total_bytes += downloaded_bytes
        total_errors += len(errors)
        total_warnings += len(warnings)

    fetched_at = datetime.datetime.now(datetime.UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "upstream": UPSTREAM,
        "commit_sha": commit,
        "tree_sha": tree_sha,
        "fetched_at": fetched_at,
        "challenges": dict(sorted(challenges.items())),
    }
    _write_manifest(corpus_dir, manifest)

    print_classification_table(challenges)

    print(
        f"SUMMARY: fetched={total_fetched} verified={total_verified} "
        f"bytes={total_bytes} errors={total_errors} warnings={total_warnings}",
        flush=True,
    )
    return 1 if total_errors else 0


if __name__ == "__main__":
    sys.exit(main())
