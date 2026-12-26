# Integrity and Evidence Model

HashGuard creates cryptographic hash baselines and compares current files with those records.

## Supported algorithms

- SHA-256
- SHA-512
- BLAKE2b

MD5 and SHA-1 are intentionally excluded from new baselines.

## Collection behavior

- Files are read in fixed-size chunks.
- Symbolic links are skipped; the target itself cannot be a symbolic link.
- Directory entries are sorted for deterministic manifests.
- A file whose size or modification timestamp changes during hashing causes the operation to fail.
- Manifest writes use a temporary file and atomic replacement.

## Verification semantics

- **Added:** a file exists now but not in the baseline.
- **Deleted:** a baseline file is no longer present.
- **Modified:** a file's size or digest differs.
- **Clean:** no added, deleted, or modified files were detected.

Modification timestamps are stored for context but are not used as the primary integrity decision.

## Limitations

A manifest is not signed. An attacker who can alter both the target files and the manifest may be able to conceal changes. Keep manifests in a separate protected location or sign them using an independently managed trust system. Hashes do not establish file safety or provenance.
