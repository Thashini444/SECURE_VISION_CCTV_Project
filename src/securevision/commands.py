"""CLI command handlers (init, run, status, stop, token, events).

Rules: no command accepts a secret on its command line; a newly created token is printed once to the terminal
and goes nowhere else (not to logs, files or events); every command fails closed on invalid configuration, a
missing or corrupt database or a missing DPAPI key.

Exit codes: 0 success, 1 refused or failed, 2 invalid configuration or usage, 3 (status) not running.
"""

from __future__ import annotations

import signal
import threading
import time
from argparse import Namespace
from pathlib import Path
from typing import Callable, TextIO

from .auth import ALLOWED_SCOPES, AuthError, TokenService
from .config import AppConfig, ConfigError, load_config
from .db import Database, DatabaseError
from .eventdb import EventIntegrityError, LifecycleLog, SqliteEventStore, jsonl_sources
from .healthdb import SqliteHealthStore
from .keystore import IntegrityKeyError, create_key, load_key
from .logging_setup import setup_logging
from .paths import PathSafetyError, resolve_within
from .runtime import Runtime, RuntimeFailure, read_status, request_stop

EXIT_OK, EXIT_FAIL, EXIT_USAGE, EXIT_NOT_RUNNING = 0, 1, 2, 3


class Context:
    def __init__(self, args: Namespace, root: Path, out: TextIO, err: TextIO) -> None:
        self.args, self.root, self.out, self.err = args, root, out, err
        self.config: AppConfig | None = None

    def say(self, text: str = "") -> None:
        print(text, file=self.out)

    def complain(self, text: str) -> None:
        print(text, file=self.err)

    def load(self) -> AppConfig | None:
        path = Path(self.args.config)
        path = path if path.is_absolute() else self.root / path
        try:
            self.config = load_config(path)
        except ConfigError as exc:
            self.complain(f"Configuration refused: {exc}")
            return None
        return self.config

    def path(self, relative: Path) -> Path:
        return resolve_within(self.root, relative)


def _guard(fn: Callable[[Context], int]) -> Callable[[Context], int]:
    def wrapper(ctx: Context) -> int:
        try:
            return fn(ctx)
        except (DatabaseError, EventIntegrityError, IntegrityKeyError, PathSafetyError, AuthError, RuntimeFailure) as exc:
            ctx.complain(f"Refused: {exc}")
            return EXIT_FAIL

    return wrapper


def _integrity_key(ctx: Context, config: AppConfig) -> bytes | None:
    if config.database.event_integrity != "hmac":
        return None
    return load_key(ctx.path(config.database.hmac_key_path))


# ---------------------------------------------------------------------- init
@_guard
def cmd_init(ctx: Context) -> int:
    config = ctx.load()
    if config is None:
        return EXIT_USAGE
    db_path = ctx.path(config.database.path)
    key_path = ctx.path(config.database.hmac_key_path)
    mode = config.database.event_integrity
    if db_path.exists():
        db = Database(db_path)  # validates schema and integrity
        try:
            key = _integrity_key(ctx, config)  # an existing chain never gets a new key
            SqliteEventStore(db, mode, key)
        finally:
            db.close()
        ctx.say("Already initialised; nothing changed.")
        return EXIT_OK
    created_key = False
    if mode == "hmac":
        if key_path.exists():
            raise IntegrityKeyError("A key file exists but there is no database; remove the orphaned key file deliberately first.")
        create_key(key_path)
        created_key = True
    try:
        db = Database(db_path, create=True)
        try:
            key = load_key(key_path) if mode == "hmac" else None
            SqliteEventStore(db, mode, key)
            LifecycleLog(db).append("initialised", "controller", f"integrity={mode}")
        finally:
            db.close()
    except BaseException:
        if created_key:
            key_path.unlink(missing_ok=True)
        for suffix in ("", "-wal", "-shm"):
            Path(str(db_path) + suffix).unlink(missing_ok=True)
        raise
    ctx.say(f"Initialised database ({mode} event integrity).")
    if mode == "hmac":
        ctx.say("A DPAPI-protected integrity key was created. Do not copy, delete or replace it: the event chain depends on it.")
    return EXIT_OK


# ---------------------------------------------------------------------- run / stop / status
@_guard
def cmd_run(ctx: Context) -> int:
    config = ctx.load()
    if config is None:
        return EXIT_USAGE
    setup_logging(ctx.path(config.storage.logs_dir))
    runtime = Runtime(config, ctx.root)
    stop_event = threading.Event()

    def on_signal(signum, frame):  # noqa: ANN001, ARG001
        stop_event.set()

    for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        number = getattr(signal, name, None)
        if number is not None:
            try:
                signal.signal(number, on_signal)
            except ValueError:  # not the main thread (tests)
                pass
    runtime.start()
    try:
        host, port = runtime.api_address
        ctx.say(f"SecureVision running. API on http://{host}:{port} (loopback only). Camera checks: TCP reachability only.")
        ctx.say("Stop with Ctrl+C or 'python -m securevision stop'.")
        reason = runtime.run_until_stopped(stop_event)
        ctx.say(f"Stopping ({reason}).")
    finally:
        runtime.stop()
    ctx.say("Stopped.")
    return EXIT_OK


@_guard
def cmd_stop(ctx: Context) -> int:
    config = ctx.load()
    if config is None:
        return EXIT_USAGE
    state_dir = ctx.path(config.runtime.state_dir)
    status = read_status(state_dir)
    if status.state != "running":
        ctx.say("Not running." if status.state == "stopped" else "Not running (stale state file; it is replaced on the next start).")
        return EXIT_FAIL
    request_stop(state_dir)
    deadline = time.monotonic() + float(ctx.args.timeout)
    while time.monotonic() < deadline:
        if read_status(state_dir).state != "running":
            ctx.say("Stopped.")
            return EXIT_OK
        time.sleep(0.25)
    ctx.complain("The runtime did not stop within the timeout. It was asked to stop; check 'status'.")
    return EXIT_FAIL


@_guard
def cmd_status(ctx: Context) -> int:
    config = ctx.load()
    if config is None:
        return EXIT_USAGE
    status = read_status(ctx.path(config.runtime.state_dir))
    if status.state == "running":
        ctx.say(f"Runtime: running (pid {status.pid}, started {status.started_utc}, API {status.api_host}:{status.api_port}, phase {status.phase})")
        ctx.say(f"Local UI: http://{status.api_host}:{status.ui_port}/login (loopback only, no TLS)" if status.ui_port else "Local UI: off")
    elif status.state == "stale":
        ctx.say("Runtime: not running (stale state file left by an earlier run)")
    else:
        ctx.say("Runtime: not running")
    db_path = ctx.path(config.database.path)
    if not db_path.exists():
        ctx.say("Database: not initialised (run 'init')")
    else:
        db = Database(db_path, readonly=True)
        try:
            events = db.query("SELECT COUNT(*) FROM events")[0][0]
            mode = (db.query("SELECT value FROM meta WHERE key = ?", ("chain_mode",)) or [("unset",)])[0][0]
            health = SqliteHealthStore(db).count()
            tokens = TokenService(db, config.auth).active_count()
            last = LifecycleLog(db).recent(1)
            ctx.say(f"Database: ok, schema {db.query('PRAGMA user_version')[0][0]}, {events} event(s), chain mode {mode}")
            ctx.say(f"Health records: {health}. Active API tokens: {tokens}.")
            if last:
                ctx.say(f"Last lifecycle record: {last[0]['kind']} at {last[0]['timestamp_utc']}")
            ctx.say("Event chain: not verified by 'status'; run 'events verify'.")
        finally:
            db.close()
    if config.cameras.transport == "rtsp":
        ctx.say("Camera connectivity: TCP plus an RTSP OPTIONS/DESCRIBE probe (best result 'rtsp_capable' unless rtsp_verify_media is on: then one valid frame is required for 'operational'); ONVIF is not implemented.")
    else:
        ctx.say("Camera connectivity: TCP reachability only; RTSP/ONVIF are not implemented, so no camera is reported operational.")
    ctx.say("API authentication: database tokens over loopback HTTP without TLS; not production authentication.")
    ctx.say(f"UI setting: {'enabled' if config.ui.enabled else 'disabled'} (port {config.ui.listen_port}; set [ui] enabled = true to turn it on).")
    return EXIT_OK if status.state == "running" else EXIT_NOT_RUNNING


# ---------------------------------------------------------------------- token
def _token_service(ctx: Context, config: AppConfig) -> tuple[Database, TokenService]:
    db = Database(ctx.path(config.database.path))
    return db, TokenService(db, config.auth)


@_guard
def cmd_token_create(ctx: Context) -> int:
    config = ctx.load()
    if config is None:
        return EXIT_USAGE
    unknown = set(ctx.args.scope or ()) - ALLOWED_SCOPES
    if unknown:
        ctx.complain(f"Unknown scope(s): {sorted(unknown)}. Allowed: {sorted(ALLOWED_SCOPES)}")
        return EXIT_USAGE
    db, service = _token_service(ctx, config)
    try:
        created = service.create(ctx.args.name, ctx.args.scope or None, ctx.args.days)
    finally:
        db.close()
    ctx.say(f"Token id:  {created.token_id}")
    ctx.say(f"Name:      {created.name}")
    ctx.say(f"Scopes:    {', '.join(created.scopes)}")
    ctx.say(f"Expires:   {created.expires_utc}")
    ctx.say("")
    ctx.say("Token (shown once; it cannot be recovered):")
    ctx.say(created.token)
    ctx.say("")
    ctx.say("Store it in a password manager. Send it as 'Authorization: Bearer <token>'. Revoke with 'token revoke <id>'.")
    return EXIT_OK


@_guard
def cmd_token_list(ctx: Context) -> int:
    config = ctx.load()
    if config is None:
        return EXIT_USAGE
    db, service = _token_service(ctx, config)
    try:
        tokens = service.list_tokens()
    finally:
        db.close()
    if not tokens:
        ctx.say("No tokens.")
    for t in tokens:
        ctx.say(f"{t['token_id']}  {t['status']:<8}  {t['name']}  scopes={','.join(t['scopes'])}  expires={t['expires_utc']}  last_used={t['last_used_utc'] or '-'}")
    return EXIT_OK


@_guard
def cmd_token_revoke(ctx: Context) -> int:
    config = ctx.load()
    if config is None:
        return EXIT_USAGE
    db, service = _token_service(ctx, config)
    try:
        changed = service.revoke(ctx.args.token_id)
    finally:
        db.close()
    ctx.say("Revoked." if changed else "No active token with that id; nothing changed.")
    return EXIT_OK if changed else EXIT_FAIL


# ---------------------------------------------------------------------- events
@_guard
def cmd_events_verify(ctx: Context) -> int:
    config = ctx.load()
    if config is None:
        return EXIT_USAGE
    key = _integrity_key(ctx, config)
    db = Database(ctx.path(config.database.path), readonly=True)
    try:
        result = SqliteEventStore(db, config.database.event_integrity, key).verify()
    finally:
        db.close()
    ctx.say(f"{'OK' if result.ok else 'FAILED'} [{result.mode}]: {result.detail}")
    if not result.ok and result.bad_seq is not None:
        ctx.say(f"First bad record: sequence {result.bad_seq}")
    return EXIT_OK if result.ok else EXIT_FAIL


@_guard
def cmd_events_import(ctx: Context) -> int:
    config = ctx.load()
    if config is None:
        return EXIT_USAGE
    source = Path(ctx.args.source)
    sources = jsonl_sources(source) if source.is_dir() else [source]
    if not sources:
        ctx.complain("No events*.jsonl files found at the source.")
        return EXIT_FAIL
    key = _integrity_key(ctx, config)
    db = Database(ctx.path(config.database.path), readonly=bool(ctx.args.dry_run))
    try:
        report = SqliteEventStore(db, config.database.event_integrity, key).import_jsonl(sources, dry_run=bool(ctx.args.dry_run))
    finally:
        db.close()
    verb = "Would import" if report.dry_run else "Imported"
    ctx.say(f"{verb} {report.imported} event(s); {report.duplicates} already imported (skipped); {report.rejected} rejected; {report.total_lines} line(s) read.")
    for where in report.rejected_locations:
        ctx.say(f"  rejected: {where}")
    ctx.say("Source files were not modified or deleted." + (" (dry run: the database was not changed)" if report.dry_run else ""))
    return EXIT_OK
