"""File hashing, manifest creation, and integrity verification."""

import fnmatch
import hashlib
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

SUPPORTED_ALGORITHMS = ("sha256", "sha512", "blake2b")
_CHUNK_SIZE = 1024 * 1024


class IntegrityError(ValueError):
    """Raised when an integrity operation cannot be completed safely."""


def _validate_algorithm(algorithm: str) -> None:
    if algorithm not in SUPPORTED_ALGORITHMS:
        raise IntegrityError(
            f"Unsupported algorithm: {algorithm}. "
            f"Choose one of: {', '.join(SUPPORTED_ALGORITHMS)}."
        )


def _validate_exclude_patterns(patterns: list[str] | None) -> list[str]:
    normalized = []
    for pattern in patterns or []:
        if not isinstance(pattern, str) or not pattern.strip():
            raise IntegrityError("Exclude patterns must be non-empty strings.")
        candidate = pattern.strip()
        parsed = PurePosixPath(candidate)
        if parsed.is_absolute() or ".." in parsed.parts or "\\" in candidate:
            raise IntegrityError(f"Unsafe exclude pattern: {candidate}")
        normalized.append(candidate)
    return sorted(set(normalized))


def _is_excluded(relative_path: str, patterns: list[str]) -> bool:
    return any(
        fnmatch.fnmatchcase(relative_path, pattern)
        or PurePosixPath(relative_path).match(pattern)
        for pattern in patterns
    )


def _enumerate_files(
    target: Path,
    exclude_path: Path | None = None,
    exclude_patterns: list[str] | None = None,
) -> list[Path]:
    if target.is_symlink():
        raise IntegrityError("The target itself cannot be a symbolic link.")
    if not target.exists():
        raise IntegrityError(f"Target does not exist: {target}")
    if target.is_file():
        candidates = [target]
    elif target.is_dir():
        candidates = []
        for item in target.rglob("*"):
            if item.is_symlink():
                continue
            if item.is_file():
                candidates.append(item)
    else:
        raise IntegrityError("Target must be a regular file or directory.")

    excluded = exclude_path.resolve(strict=False) if exclude_path else None
    patterns = _validate_exclude_patterns(exclude_patterns)
    files = [
        item for item in candidates
        if (excluded is None or item.resolve(strict=False) != excluded)
        and not _is_excluded(_relative_path(target, item), patterns)
    ]
    return sorted(files, key=lambda item: item.as_posix())


def _relative_path(target: Path, item: Path) -> str:
    if target.is_file():
        return item.name
    return item.relative_to(target).as_posix()


def hash_file(path: Path, algorithm: str = "sha256") -> tuple[str, int, int]:
    """Hash a regular file and reject changes observed during the read."""
    _validate_algorithm(algorithm)
    if path.is_symlink() or not path.is_file():
        raise IntegrityError(f"Not a regular file: {path}")
    try:
        before = path.stat()
        digest = hashlib.new(algorithm)
        with path.open("rb") as handle:
            while chunk := handle.read(_CHUNK_SIZE):
                digest.update(chunk)
        after = path.stat()
    except OSError as exc:
        raise IntegrityError(f"Unable to read {path}: {exc}") from exc

    if before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns:
        raise IntegrityError(f"File changed while being hashed: {path}")
    return digest.hexdigest(), after.st_size, after.st_mtime_ns


def build_manifest(
    target_value: str | Path,
    algorithm: str = "sha256",
    exclude_path: str | Path | None = None,
    exclude_patterns: list[str] | None = None,
) -> dict[str, Any]:
    """Build a deterministic baseline for one file or a directory tree."""
    _validate_algorithm(algorithm)
    target = Path(target_value)
    if not target.exists() or target.is_symlink():
        raise IntegrityError(f"Invalid target: {target}")
    target = target.resolve()
    exclude = Path(exclude_path).resolve(strict=False) if exclude_path else None
    if target.is_file() and exclude == target:
        raise IntegrityError("The manifest path cannot overwrite the target file.")

    patterns = _validate_exclude_patterns(exclude_patterns)
    files = _enumerate_files(target, exclude, patterns)
    records = []
    for item in files:
        digest, size, mtime_ns = hash_file(item, algorithm)
        records.append({
            "path": _relative_path(target, item),
            "size_bytes": size,
            "mtime_ns": mtime_ns,
            "hash": digest,
        })
    generated_at = datetime.now(timezone.utc).isoformat()
    return {
        "schema_version": 1,
        "report_schema_version": "1.0",
        "report_type": "integrity_baseline",
        "tool": "CyberSentinel HashGuard",
        "version": "0.1.0",
        "generated_at": generated_at,
        "algorithm": algorithm,
        "target_name": target.name,
        "created_at": generated_at,
        "exclude_patterns": patterns,
        "files": records,
    }


def write_manifest(path_value: str | Path, manifest: dict[str, Any]) -> None:
    """Write a manifest atomically in the destination directory."""
    path = Path(path_value)
    parent = path.parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
        temporary_name = None
        try:
            with tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", dir=parent, prefix=f".{path.name}.",
                suffix=".tmp", delete=False
            ) as handle:
                temporary_name = handle.name
                json.dump(manifest, handle, indent=2, ensure_ascii=False)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_name, path)
        finally:
            if temporary_name and os.path.exists(temporary_name):
                os.unlink(temporary_name)
    except OSError as exc:
        raise IntegrityError(f"Unable to write manifest {path}: {exc}") from exc


def load_manifest(path_value: str | Path) -> dict[str, Any]:
    """Load and validate a HashGuard manifest."""
    path = Path(path_value)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise IntegrityError(f"Unable to read manifest {path}: {exc}") from exc

    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise IntegrityError("Unsupported or invalid manifest schema.")
    _validate_algorithm(data.get("algorithm"))
    records = data.get("files")
    if not isinstance(records, list):
        raise IntegrityError("Manifest files must be a list.")
    patterns = data.get("exclude_patterns", [])
    if not isinstance(patterns, list):
        raise IntegrityError("Manifest exclude_patterns must be a list.")
    _validate_exclude_patterns(patterns)

    seen: set[str] = set()
    for record in records:
        if not isinstance(record, dict):
            raise IntegrityError("Manifest contains an invalid file record.")
        relative = record.get("path")
        digest = record.get("hash")
        size = record.get("size_bytes")
        if not isinstance(relative, str) or not relative:
            raise IntegrityError("Manifest contains an invalid file path.")
        parsed = PurePosixPath(relative)
        if parsed.is_absolute() or ".." in parsed.parts or "\\" in relative:
            raise IntegrityError(f"Unsafe manifest path: {relative}")
        if relative in seen:
            raise IntegrityError(f"Duplicate manifest path: {relative}")
        seen.add(relative)
        if not isinstance(digest, str) or not digest:
            raise IntegrityError(f"Invalid hash for manifest path: {relative}")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise IntegrityError(f"Invalid size for manifest path: {relative}")
    return data


def verify_manifest(
    target_value: str | Path,
    manifest: dict[str, Any],
    exclude_path: str | Path | None = None,
    check_metadata: bool = False,
) -> dict[str, Any]:
    """Compare a target tree against a previously loaded manifest."""
    algorithm = manifest["algorithm"]
    _validate_algorithm(algorithm)
    target = Path(target_value)
    if not target.exists() or target.is_symlink():
        raise IntegrityError(f"Invalid target: {target}")
    target = target.resolve()
    current_files = _enumerate_files(
        target,
        Path(exclude_path).resolve(strict=False) if exclude_path else None,
        _validate_exclude_patterns(manifest.get("exclude_patterns", [])),
    )
    current: dict[str, dict[str, Any]] = {}
    for item in current_files:
        digest, size, mtime_ns = hash_file(item, algorithm)
        relative = _relative_path(target, item)
        current[relative] = {"hash": digest, "size_bytes": size, "mtime_ns": mtime_ns}

    expected = {record["path"]: record for record in manifest["files"]}
    added = sorted(set(current) - set(expected))
    deleted = sorted(set(expected) - set(current))
    modified = sorted(
        path for path in set(current) & set(expected)
        if current[path]["hash"] != expected[path]["hash"]
        or current[path]["size_bytes"] != expected[path]["size_bytes"]
    )
    metadata_changed = sorted(
        path for path in set(current) & set(expected)
        if check_metadata
        and current[path]["mtime_ns"] != expected[path].get("mtime_ns")
    )
    changed = added or deleted or modified or metadata_changed
    return {
        "report_schema_version": "1.0",
        "report_type": "integrity_verification",
        "tool": "CyberSentinel HashGuard",
        "version": "0.1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "status": "clean" if not changed else "changed",
        "target": str(target),
        "algorithm": algorithm,
        "checked_files": len(current),
        "added": added,
        "deleted": deleted,
        "modified": modified,
        "metadata_changed": metadata_changed,
        "metadata_checked": check_metadata,
    }



def to_integration_report(
    native_report: dict[str, Any],
    case_id: str | None = None,
    baseline: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Normalize a native baseline or verification result for suite integration."""
    report_type = native_report.get("report_type")
    generated_at = native_report.get("generated_at")
    common: dict[str, Any] = {
        "schema_version": "1.0",
        "report_type": report_type,
        "tool": "CyberSentinel HashGuard",
        "tool_version": native_report.get("version", "0.1.0"),
        "generated_at": generated_at,
        "summary": {},
        "findings": [],
        "artifacts": [],
        "data": native_report,
    }
    selected_case_id = case_id or native_report.get("case_id")
    if selected_case_id:
        common["case_id"] = selected_case_id

    if report_type == "integrity_baseline":
        records = native_report.get("files", [])
        common["summary"] = {
            "status": "baseline_created",
            "files": len(records),
            "algorithm": native_report.get("algorithm"),
        }
        for record in records:
            artifact: dict[str, Any] = {
                "reference": record["path"],
                "role": "evidence",
                "size_bytes": record["size_bytes"],
            }
            if native_report.get("algorithm") == "sha256":
                artifact["sha256"] = record["hash"]
            common["artifacts"].append(artifact)
        common["provenance"] = {
            "operation": "baseline_creation",
            "algorithm": native_report.get("algorithm"),
            "target_name": native_report.get("target_name"),
        }
        return common

    if report_type != "integrity_verification":
        raise IntegrityError("Unsupported native report type for integration export.")

    categories = ("added", "deleted", "modified", "metadata_changed")
    counts = {category: len(native_report.get(category, [])) for category in categories}
    common["summary"] = {
        "status": native_report.get("status"),
        "checked_files": native_report.get("checked_files", 0),
        **counts,
    }
    descriptions = {
        "added": "A file is present in the current target but absent from the baseline.",
        "deleted": "A file recorded in the baseline is absent from the current target.",
        "modified": "A file's content hash or size differs from the baseline.",
        "metadata_changed": "A recorded modification timestamp differs from the baseline.",
    }
    for category in categories:
        for path in native_report.get(category, []):
            common["findings"].append({
                "rule_id": f"integrity.file_{category}",
                "title": f"File {category.replace('_', ' ')}",
                "description": f"{descriptions[category]} Path: {path}",
                "severity": "unknown",
                "evidence_refs": [path],
            })
    common["provenance"] = {
        "operation": "integrity_verification",
        "algorithm": native_report.get("algorithm"),
        "metadata_checked": native_report.get("metadata_checked", False),
    }
    if baseline:
        common["data"]["baseline"] = {
            "target_name": baseline.get("target_name"),
            "created_at": baseline.get("created_at"),
        }
    return common
