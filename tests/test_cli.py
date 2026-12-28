import json

import pytest

from cybersentinel_hashguard.core import build_manifest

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



def test_cli_exports_normalized_baseline_and_persists_case_id(monkeypatch, tmp_path, capsys):
    target = tmp_path / "evidence"
    target.mkdir()
    (target / "sample.txt").write_text("evidence")
    manifest = tmp_path / "baseline.json"
    integration = tmp_path / "baseline-report.json"
    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-hashguard", "create", str(target), "--manifest", str(manifest),
            "--integration-output", str(integration), "--case-id", "CASE-001",
        ],
    )
    assert main() == 0
    capsys.readouterr()
    native = json.loads(manifest.read_text(encoding="utf-8"))
    report = json.loads(integration.read_text(encoding="utf-8"))
    assert native["case_id"] == "CASE-001"
    assert report["schema_version"] == "1.0"
    assert report["report_type"] == "integrity_baseline"
    assert report["case_id"] == "CASE-001"
    assert report["artifacts"][0]["reference"] == "sample.txt"
    assert len(report["artifacts"][0]["sha256"]) == 64


def test_cli_exports_verification_findings_and_reuses_case_id(monkeypatch, tmp_path, capsys):
    target = tmp_path / "evidence"
    target.mkdir()
    sample = target / "sample.txt"
    sample.write_text("before")
    manifest = tmp_path / "baseline.json"
    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-hashguard", "create", str(target), "--manifest", str(manifest),
            "--case-id", "CASE-002", "--integration-output", str(tmp_path / "created.json"),
        ],
    )
    assert main() == 0
    capsys.readouterr()
    sample.write_text("after")
    integration = tmp_path / "verification-report.json"
    monkeypatch.setattr(
        "sys.argv", ["cs-hashguard", "verify", str(target), "--manifest", str(manifest),
                     "--integration-output", str(integration)],
    )
    assert main() == 1
    capsys.readouterr()
    report = json.loads(integration.read_text(encoding="utf-8"))
    assert report["case_id"] == "CASE-002"
    assert report["report_type"] == "integrity_verification"
    assert report["findings"][0]["rule_id"] == "integrity.file_modified"
    assert report["findings"][0]["severity"] == "unknown"
    assert report["findings"][0]["evidence_refs"] == ["sample.txt"]


def test_cli_requires_integration_output_for_case_id(monkeypatch, tmp_path, capsys):
    target = tmp_path / "evidence"
    target.mkdir()
    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-hashguard", "create", str(target), "--manifest", str(tmp_path / "base.json"),
            "--case-id", "CASE-003",
        ],
    )
    assert main() == 2
    assert "--case-id requires --integration-output" in capsys.readouterr().err


def test_cli_rejects_integration_output_inside_target(monkeypatch, tmp_path, capsys):
    target = tmp_path / "evidence"
    target.mkdir()
    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-hashguard", "create", str(target), "--manifest", str(tmp_path / "base.json"),
            "--integration-output", str(target / "report.json"),
        ],
    )
    assert main() == 2
    assert "outside the target" in capsys.readouterr().err


def test_non_sha256_baseline_does_not_mislabel_digest_as_sha256(tmp_path):
    from cybersentinel_hashguard.core import to_integration_report

    target = tmp_path / "sample.txt"
    target.write_text("evidence")
    native = build_manifest(target, algorithm="sha512")
    report = to_integration_report(native)
    assert "sha256" not in report["artifacts"][0]
    assert report["provenance"]["algorithm"] == "sha512"
