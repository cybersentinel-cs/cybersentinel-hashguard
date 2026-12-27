# Changelog

## [Unreleased]

### Added
- Optional modification-time verification to detect metadata-only changes without changing the default content-integrity behavior.
- Repeatable glob-based file exclusions stored in manifests and automatically reused during verification.
- Validation for unsafe exclusion patterns and compatibility with existing manifests that omit exclusions.

All notable changes to CyberSentinel HashGuard are documented here.

## [0.1.0] - 2026-12-26

### Added
- SHA-256, SHA-512, and BLAKE2b file hashing.
- Recursive directory baseline creation and verification.
- Detection of added, deleted, and modified files.
- Symlink-safe traversal and atomic manifest writes.
- JSON CLI, safety documentation, automated tests, and CI.
