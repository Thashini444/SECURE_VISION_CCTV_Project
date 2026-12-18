"""Command-line entry point: ``python -m securevision <command>``.

Commands:
  doctor              Validate configuration and local environment (read-only, no network).
  init                Create the database and, in hmac mode, the DPAPI-protected integrity key.
  run                 Start the controller (loopback API, health monitor). Ctrl+C stops it.
  status              Show runtime and database state.
  stop                Ask a running controller to stop.
  token create|list|revoke   Manage API tokens (a new token is shown once).
  events verify       Verify the event hash chain.
  events import-jsonl Import legacy JSONL events (use --dry-run first).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import commands
from .doctor import format_report, run_checks

DEFAULT_CONFIG = Path("config/securevision.toml")
PROJECT_ROOT = Path(__file__).resolve().parents[2]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="securevision")
    sub = parser.add_subparsers(dest="command", required=True)

    def add(name: str, help_text: str, parent=sub) -> argparse.ArgumentParser:
        p = parent.add_parser(name, help=help_text)
        p.add_argument("--config", type=Path, default=DEFAULT_CONFIG, help="path to TOML config")
        return p

    add("doctor", "validate configuration and environment")
    add("init", "create the database and integrity key")
    add("run", "start the controller")
    add("status", "show runtime and database state")
    stop = add("stop", "ask a running controller to stop")
    stop.add_argument("--timeout", type=float, default=15.0, help="seconds to wait for shutdown")

    token = sub.add_parser("token", help="manage API tokens")
    token_sub = token.add_subparsers(dest="token_command", required=True)
    create = add("create", "create a token (shown once)", token_sub)
    create.add_argument("name", help="a label, e.g. operator-console")
    create.add_argument("--scope", action="append", help="repeatable; default is all read scopes")
    create.add_argument("--days", type=int, default=None, help="lifetime in days (default from config)")
    add("list", "list tokens (no secrets)", token_sub)
    revoke = add("revoke", "revoke a token by id", token_sub)
    revoke.add_argument("token_id")

    events = sub.add_parser("events", help="event store tools")
    events_sub = events.add_subparsers(dest="events_command", required=True)
    add("verify", "verify the event hash chain", events_sub)
    imp = add("import-jsonl", "import legacy JSONL events", events_sub)
    imp.add_argument("--source", type=Path, required=True, help="a JSONL file or a directory containing events.jsonl")
    imp.add_argument("--dry-run", action="store_true", help="report only; change nothing")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "doctor":
        config_path = args.config if args.config.is_absolute() else PROJECT_ROOT / args.config
        results = run_checks(config_path, PROJECT_ROOT)
        print(format_report(results))
        return 0 if all(r.passed for r in results) else 1

    ctx = commands.Context(args, PROJECT_ROOT, sys.stdout, sys.stderr)
    handlers = {
        "init": commands.cmd_init,
        "run": commands.cmd_run,
        "status": commands.cmd_status,
        "stop": commands.cmd_stop,
    }
    if args.command in handlers:
        return handlers[args.command](ctx)
    if args.command == "token":
        return {"create": commands.cmd_token_create, "list": commands.cmd_token_list, "revoke": commands.cmd_token_revoke}[args.token_command](ctx)
    if args.command == "events":
        return {"verify": commands.cmd_events_verify, "import-jsonl": commands.cmd_events_import}[args.events_command](ctx)
    return 2


if __name__ == "__main__":
    sys.exit(main())
