# CyberSentinel HashGuard

**CyberSentinel HashGuard** creates file-integrity baselines and verifies files against them.

## Features

- SHA-256, SHA-512, and BLAKE2b hashing.
- Single-file and recursive directory baselines.
- Deterministic manifests with relative paths, sizes, and hashes.
- Detection of modified, added, and deleted files.
- Optional modification-time verification with `--check-metadata`.
- Symlinks are skipped rather than followed.
- Atomic manifest writes.
- Repeatable glob-based exclusions stored in the baseline and reused during verification.
- JSON output and a command-line interface.

## Installation

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
```

## Usage

Create a baseline:

```bash
cs-hashguard create ./evidence --manifest evidence-baseline.json
```

Verify file contents later:

```bash
cs-hashguard verify ./evidence --manifest evidence-baseline.json
```

Also compare recorded modification timestamps:

```bash
cs-hashguard verify ./evidence --manifest evidence-baseline.json --check-metadata
```

Metadata checking is optional because timestamps can legitimately change when files are copied, restored, or extracted.

Exclude generated or irrelevant files from a baseline (patterns are saved in the manifest and automatically reused during verification):

```bash
cs-hashguard create ./project --manifest project-baseline.json --exclude '*.log' --exclude 'build/**' --exclude '.cache/**'
cs-hashguard verify ./project --manifest project-baseline.json
```

Choose another algorithm:

```bash
cs-hashguard create ./important-files --manifest baseline.json --algorithm sha512
```

## Important limitations

- A manifest is not digitally signed. Protect it separately from the files being monitored.
- Exclusion patterns intentionally remove matching files from integrity coverage; review and protect the manifest's exclusion list.
- Hashes establish whether bytes changed; they do not prove that a file is safe or malicious.
- File permissions, ownership, alternate data streams, and extended attributes are not included.
- Symlinks are skipped and are not part of the baseline.
- Files changing while being hashed cause the operation to fail rather than silently create an unreliable baseline.

Use HashGuard on files and directories you are authorized to inspect. Store baseline manifests in a protected location.

## Project status

Version 0.1.0 — Alpha.

## License

MIT. See [LICENSE](LICENSE).
