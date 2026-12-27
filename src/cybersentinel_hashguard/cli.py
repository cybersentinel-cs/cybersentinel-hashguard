"""Command-line interface for CyberSentinel HashGuard."""

import argparse
import json
import sys
from pathlib import Path

from cybersentinel_hashguard import __version__
from cybersentinel_hashguard.core import (
    SUPPORTED_ALGORITHMS,
    IntegrityError,
    build_manifest,
    load_manifest,
    verify_manifest,
    write_manifest,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cs-hashguard",
        description="Create and verify file-integrity baselines.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    create = commands.add_parser("create", help="Create a new integrity baseline.")
    create.add_argument("target", type=Path, help="File or directory to baseline.")
    create.add_argument("--manifest", type=Path, required=True, help="Manifest output path.")
    create.add_argument(
        "--algorithm", choices=SUPPORTED_ALGORITHMS, default="sha256", help="Hash algorithm."
    )
    create.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Exclude matching relative paths (repeatable; stored in the manifest).",
    )

    verify = commands.add_parser("verify", help="Verify a target against a baseline.")
    verify.add_argument("target", type=Path, help="File or directory to verify.")
    verify.add_argument("--manifest", type=Path, required=True, help="Existing manifest path.")
    verify.add_argument(
        "--check-metadata",
        action="store_true",
        help="Also compare recorded modification timestamps (may differ after copying files).",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        if args.command == "create":
            manifest = build_manifest(
                args.target,
                algorithm=args.algorithm,
                exclude_path=args.manifest,
                exclude_patterns=args.exclude,
            )
            write_manifest(args.manifest, manifest)
            result = {
                "status": "created",
                "manifest": str(args.manifest),
                "algorithm": args.algorithm,
                "files": len(manifest["files"]),
            }
            exit_code = 0
        else:
            manifest = load_manifest(args.manifest)
            result = verify_manifest(
                args.target,
                manifest,
                exclude_path=args.manifest,
                check_metadata=args.check_metadata,
            )
            exit_code = 0 if result["status"] == "clean" else 1
    except IntegrityError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    sys.stdout.write(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
