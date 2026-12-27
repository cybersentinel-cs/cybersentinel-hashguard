import hashlib
import json
import os

import pytest

from cybersentinel_hashguard.core import (
    IntegrityError,
    _enumerate_files,
    build_manifest,
    hash_file,
    load_manifest,
    verify_manifest,
    write_manifest,
)


def test_hash_file_matches_sha256(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"hello")
    digest, size, _mtime = hash_file(sample)
    assert digest == hashlib.sha256(b"hello").hexdigest()
    assert size == 5


def test_hash_file_handles_empty_files(tmp_path):
    sample = tmp_path / "empty.txt"
    sample.write_bytes(b"")
    digest, size, _mtime = hash_file(sample)
    assert digest == hashlib.sha256(b"").hexdigest()
    assert size == 0


@pytest.mark.parametrize("algorithm", ["sha256", "sha512", "blake2b"])
def test_build_manifest_supports_algorithms(tmp_path, algorithm):
    sample = tmp_path / "sample.txt"
    sample.write_text("baseline")
    manifest = build_manifest(sample, algorithm=algorithm)
    assert manifest["algorithm"] == algorithm
    assert manifest["files"][0]["path"] == "sample.txt"


def test_build_directory_manifest_skips_symlinks_and_excludes_manifest(tmp_path):
    root = tmp_path / "evidence"
    root.mkdir()
    (root / "a.txt").write_text("A")
    (root / "b.txt").write_text("B")
    manifest_path = root / "baseline.json"
    manifest_path.write_text("{}")
    try:
        (root / "link.txt").symlink_to(root / "a.txt")
    except (OSError, NotImplementedError):
        pass
    manifest = build_manifest(root, exclude_path=manifest_path)
    assert [item["path"] for item in manifest["files"]] == ["a.txt", "b.txt"]


def test_verify_clean_manifest(tmp_path):
    root = tmp_path / "data"
    root.mkdir()
    (root / "one.txt").write_text("one")
    manifest = build_manifest(root)
    result = verify_manifest(root, manifest)
    assert result["status"] == "clean"
    assert result["checked_files"] == 1


def test_verify_detects_added_deleted_and_modified_files(tmp_path):
    root = tmp_path / "data"
    root.mkdir()
    (root / "keep.txt").write_text("original")
    (root / "delete.txt").write_text("remove")
    manifest = build_manifest(root)
    (root / "keep.txt").write_text("changed")
    (root / "delete.txt").unlink()
    (root / "added.txt").write_text("new")
    result = verify_manifest(root, manifest)
    assert result["status"] == "changed"
    assert result["modified"] == ["keep.txt"]
    assert result["deleted"] == ["delete.txt"]
    assert result["added"] == ["added.txt"]


def test_manifest_round_trip(tmp_path):
    root = tmp_path / "data"
    root.mkdir()
    (root / "file.txt").write_text("value")
    manifest = build_manifest(root)
    path = tmp_path / "baseline.json"
    write_manifest(path, manifest)
    loaded = load_manifest(path)
    assert verify_manifest(root, loaded)["status"] == "clean"
    assert json.loads(path.read_text())["schema_version"] == 1


@pytest.mark.parametrize("algorithm", ["md5", "sha1", "invalid"])
def test_reject_unsupported_algorithm(tmp_path, algorithm):
    sample = tmp_path / "file"
    sample.write_text("x")
    with pytest.raises(IntegrityError):
        build_manifest(sample, algorithm=algorithm)


def test_reject_symlink_target_and_missing_target(tmp_path):
    with pytest.raises(IntegrityError):
        build_manifest(tmp_path / "missing")
    target = tmp_path / "target"
    target.write_text("x")
    link = tmp_path / "link"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("Symbolic links are not available.")
    with pytest.raises(IntegrityError):
        build_manifest(link)


def test_reject_manifest_path_traversal_and_duplicate_entries(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps({
        "schema_version": 1,
        "algorithm": "sha256",
        "files": [{"path": "../escape", "hash": "abc", "size_bytes": 1}],
    }))
    with pytest.raises(IntegrityError, match="Unsafe"):
        load_manifest(path)
    path.write_text(json.dumps({
        "schema_version": 1,
        "algorithm": "sha256",
        "files": [
            {"path": "same", "hash": "a", "size_bytes": 1},
            {"path": "same", "hash": "b", "size_bytes": 1},
        ],
    }))
    with pytest.raises(IntegrityError, match="Duplicate"):
        load_manifest(path)


def test_manifest_cannot_overwrite_single_file_target(tmp_path):
    target = tmp_path / "important.txt"
    target.write_text("important")
    with pytest.raises(IntegrityError, match="cannot overwrite"):
        build_manifest(target, exclude_path=target)


def test_hash_file_rejects_symlink(tmp_path):
    target = tmp_path / "target.txt"
    target.write_text("content")
    link = tmp_path / "link.txt"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("Symbolic links are not available.")
    with pytest.raises(IntegrityError):
        hash_file(link)



def test_enumerate_files_rejects_missing_and_symlink_targets(tmp_path):
    with pytest.raises(IntegrityError, match="does not exist"):
        _enumerate_files(tmp_path / "missing")
    target = tmp_path / "target.txt"
    target.write_text("data")
    link = tmp_path / "link.txt"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("Symbolic links are not available.")
    with pytest.raises(IntegrityError, match="symbolic link"):
        _enumerate_files(link)


def test_enumerate_files_rejects_special_files(tmp_path):
    import os

    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFO files are not supported on this platform.")
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(IntegrityError, match="regular file or directory"):
        _enumerate_files(fifo)


def test_hash_file_wraps_read_errors(monkeypatch, tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_text("content")

    def fail_open(*_args, **_kwargs):
        raise OSError("read denied")

    monkeypatch.setattr(type(sample), "open", fail_open)
    with pytest.raises(IntegrityError, match="read denied"):
        hash_file(sample)


def test_hash_file_detects_change_during_read(monkeypatch, tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_text("before")
    original_open = type(sample).open

    class MutatingReader:
        def __init__(self, handle):
            self.handle = handle
            self.mutated = False

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            self.handle.close()

        def read(self, size):
            chunk = self.handle.read(size)
            if chunk and not self.mutated:
                self.mutated = True
                with original_open(sample, "wb") as writer:
                    writer.write(b"content changed during hash")
            return chunk

    def open_with_mutation(path, *args, **kwargs):
        return MutatingReader(original_open(path, *args, **kwargs))

    monkeypatch.setattr(type(sample), "open", open_with_mutation)
    with pytest.raises(IntegrityError, match="changed while being hashed"):
        hash_file(sample)


def test_write_manifest_cleans_temporary_file_on_replace_error(monkeypatch, tmp_path):
    import cybersentinel_hashguard.core as core

    destination = tmp_path / "manifest.json"

    def fail_replace(*_args):
        raise OSError("replace failed")

    monkeypatch.setattr(core.os, "replace", fail_replace)
    with pytest.raises(IntegrityError, match="replace failed"):
        write_manifest(destination, {"schema_version": 1})
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "payload",
    [
        [],
        {"schema_version": 1, "algorithm": "sha256", "files": "not-a-list"},
        {"schema_version": 1, "algorithm": "sha256", "files": [["not", "a", "record"]]},
        {
            "schema_version": 1, "algorithm": "sha256",
            "files": [{"path": "", "hash": "a", "size_bytes": 1}],
        },
        {
            "schema_version": 1, "algorithm": "sha256",
            "files": [{"path": "a", "hash": "", "size_bytes": 1}],
        },
        {
            "schema_version": 1, "algorithm": "sha256",
            "files": [{"path": "a", "hash": "a", "size_bytes": True}],
        },
        {
            "schema_version": 1, "algorithm": "sha256",
            "files": [{"path": "folder\\\\file", "hash": "a", "size_bytes": 1}],
        },
    ],
)
def test_load_manifest_rejects_invalid_records(tmp_path, payload):
    path = tmp_path / "invalid.json"
    path.write_text(json.dumps(payload))
    with pytest.raises(IntegrityError):
        load_manifest(path)


def test_load_manifest_wraps_missing_and_invalid_json(tmp_path):
    with pytest.raises(IntegrityError, match="Unable to read manifest"):
        load_manifest(tmp_path / "missing.json")
    invalid = tmp_path / "invalid.json"
    invalid.write_text("{broken")
    with pytest.raises(IntegrityError, match="Unable to read manifest"):
        load_manifest(invalid)


def test_verify_rejects_missing_target(tmp_path):
    with pytest.raises(IntegrityError, match="Invalid target"):
        verify_manifest(tmp_path / "missing", {"algorithm": "sha256", "files": []})


def test_build_empty_directory_manifest(tmp_path):
    root = tmp_path / "empty"
    root.mkdir()
    manifest = build_manifest(root)
    assert manifest["files"] == []



def test_exclude_glob_patterns_are_recorded_and_applied_during_verification(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "main.py").write_text("print('safe')")
    (root / "debug.log").write_text("debug")
    cache = root / "build"
    cache.mkdir()
    (cache / "artifact.tmp").write_text("temporary")
    manifest = build_manifest(
        root,
        exclude_patterns=["*.log", "build/**"],
    )
    assert [item["path"] for item in manifest["files"]] == ["main.py"]
    assert manifest["exclude_patterns"] == ["*.log", "build/**"]

    (root / "new.log").write_text("ignored")
    result = verify_manifest(root, manifest)
    assert result["status"] == "clean"


@pytest.mark.parametrize("pattern", ["", "../*.log", "/etc/*", "folder\\\\secret"])
def test_reject_unsafe_exclude_patterns(tmp_path, pattern):
    root = tmp_path / "project"
    root.mkdir()
    (root / "file.txt").write_text("content")
    with pytest.raises(IntegrityError, match="Exclude patterns|Unsafe"):
        build_manifest(root, exclude_patterns=[pattern])


def test_load_manifest_rejects_invalid_exclude_pattern_schema(tmp_path):
    path = tmp_path / "bad-exclusions.json"
    path.write_text(json.dumps({
        "schema_version": 1,
        "algorithm": "sha256",
        "exclude_patterns": "../*.log",
        "files": [],
    }))
    with pytest.raises(IntegrityError, match="exclude_patterns"):
        load_manifest(path)


def test_legacy_manifest_without_exclusions_remains_compatible(tmp_path):
    root = tmp_path / "data"
    root.mkdir()
    (root / "file.txt").write_text("content")
    manifest = build_manifest(root)
    manifest.pop("exclude_patterns")
    assert verify_manifest(root, manifest)["status"] == "clean"


def test_metadata_changes_are_optional_during_verification(tmp_path):
    target = tmp_path / "evidence"
    target.mkdir()
    sample = target / "note.txt"
    sample.write_text("unchanged bytes")
    manifest = build_manifest(target)

    stat = sample.stat()
    os.utime(sample, ns=(stat.st_atime_ns, stat.st_mtime_ns + 2_000_000_000))

    assert verify_manifest(target, manifest)["status"] == "clean"
    result = verify_manifest(target, manifest, check_metadata=True)
    assert result["status"] == "changed"
    assert result["metadata_changed"] == ["note.txt"]
    assert result["metadata_checked"] is True


def test_baseline_and_verification_use_common_report_envelope(tmp_path):
    target = tmp_path / "evidence"
    target.mkdir()
    (target / "sample.txt").write_text("evidence")
    manifest = build_manifest(target)
    assert manifest["report_schema_version"] == "1.0"
    assert manifest["report_type"] == "integrity_baseline"
    assert manifest["tool"] == "CyberSentinel HashGuard"
    assert manifest["generated_at"]

    result = verify_manifest(target, manifest)
    assert result["report_schema_version"] == "1.0"
    assert result["report_type"] == "integrity_verification"
    assert result["tool"] == "CyberSentinel HashGuard"
    assert result["generated_at"]
