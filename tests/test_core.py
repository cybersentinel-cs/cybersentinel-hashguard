import hashlib
import json

import pytest

from cybersentinel_hashguard.core import (
    IntegrityError,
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
