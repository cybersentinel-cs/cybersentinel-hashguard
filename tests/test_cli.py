import json

import pytest

from cybersentinel_hashguard.cli import main


def test_cli_create_and_verify(monkeypatch, tmp_path, capsys):
    target = tmp_path / "evidence"
    target.mkdir()
    (target / "note.txt").write_text("evidence")
    manifest = tmp_path / "baseline.json"

    monkeypatch.setattr(
        "sys.argv",
        ["cs-hashguard", "create", str(target), "--manifest", str(manifest)],
    )
    assert main() == 0
    created = json.loads(capsys.readouterr().out)
    assert created["status"] == "created"

    monkeypatch.setattr(
        "sys.argv",
        ["cs-hashguard", "verify", str(target), "--manifest", str(manifest)],
    )
    assert main() == 0
    verified = json.loads(capsys.readouterr().out)
    assert verified["status"] == "clean"


def test_cli_returns_one_when_integrity_changes(monkeypatch, tmp_path, capsys):
    target = tmp_path / "data"
    target.mkdir()
    sample = target / "file.txt"
    sample.write_text("before")
    manifest = tmp_path / "baseline.json"
    monkeypatch.setattr(
        "sys.argv",
        ["cs-hashguard", "create", str(target), "--manifest", str(manifest)],
    )
    assert main() == 0
    capsys.readouterr()
    sample.write_text("after")
    monkeypatch.setattr(
        "sys.argv",
        ["cs-hashguard", "verify", str(target), "--manifest", str(manifest)],
    )
    assert main() == 1
    assert json.loads(capsys.readouterr().out)["modified"] == ["file.txt"]


def test_cli_rejects_invalid_manifest(monkeypatch, tmp_path, capsys):
    target = tmp_path / "data"
    target.mkdir()
    manifest = tmp_path / "bad.json"
    manifest.write_text("{}")
    monkeypatch.setattr(
        "sys.argv",
        ["cs-hashguard", "verify", str(target), "--manifest", str(manifest)],
    )
    assert main() == 2
    assert "Error:" in capsys.readouterr().err


def test_cli_module_entrypoint(monkeypatch):
    import runpy

    monkeypatch.setattr("cybersentinel_hashguard.cli.main", lambda: 4)
    with pytest.raises(SystemExit) as exc_info:
        runpy.run_module("cybersentinel_hashguard.__main__", run_name="__main__")
    assert exc_info.value.code == 4



def test_cli_create_persists_exclude_patterns(monkeypatch, tmp_path, capsys):
    target = tmp_path / "evidence"
    target.mkdir()
    (target / "keep.txt").write_text("keep")
    (target / "skip.log").write_text("skip")
    manifest = tmp_path / "baseline.json"
    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-hashguard", "create", str(target), "--manifest", str(manifest),
            "--exclude", "*.log",
        ],
    )
    assert main() == 0
    capsys.readouterr()
    stored = json.loads(manifest.read_text(encoding="utf-8"))
    assert stored["exclude_patterns"] == ["*.log"]

    (target / "later.log").write_text("also skipped")
    monkeypatch.setattr(
        "sys.argv",
        ["cs-hashguard", "verify", str(target), "--manifest", str(manifest)],
    )
    assert main() == 0
    assert json.loads(capsys.readouterr().out)["status"] == "clean"


def test_cli_can_check_recorded_file_metadata(monkeypatch, tmp_path, capsys):
    import os

    target = tmp_path / "evidence"
    target.mkdir()
    sample = target / "note.txt"
    sample.write_text("same bytes")
    manifest = tmp_path / "baseline.json"

    monkeypatch.setattr(
        "sys.argv",
        ["cs-hashguard", "create", str(target), "--manifest", str(manifest)],
    )
    assert main() == 0
    capsys.readouterr()

    stat = sample.stat()
    os.utime(sample, ns=(stat.st_atime_ns, stat.st_mtime_ns + 2_000_000_000))
    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-hashguard", "verify", str(target), "--manifest", str(manifest),
            "--check-metadata",
        ],
    )
    assert main() == 1
    result = json.loads(capsys.readouterr().out)
    assert result["metadata_changed"] == ["note.txt"]
