"""Command-line entry point: ``python -m securevision <command>``.

Commands:
  doctor   Validate configuration and local environment (read-only, no network).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .doctor import format_report, run_checks

DEFAULT_CONFIG = Path("config/securevision.toml")
PROJECT_ROOT = Path(__file__).resolve().parents[2]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="securevision")
    sub = parser.add_subparsers(dest="command", required=True)
    doctor = sub.add_parser("doctor", help="validate configuration and environment")
    doctor.add_argument("--config", type=Path, default=DEFAULT_CONFIG, help="path to TOML config")
    args = parser.parse_args(argv)

    if args.command == "doctor":
        config_path = args.config if args.config.is_absolute() else PROJECT_ROOT / args.config
        results = run_checks(config_path, PROJECT_ROOT)
        print(format_report(results))
        return 0 if all(r.passed for r in results) else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
