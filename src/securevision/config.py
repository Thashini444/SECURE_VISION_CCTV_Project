"""Configuration loading and validation with secure-by-default values.

Rules enforced here (see SECURITY_REQUIREMENTS.md):
  * Unknown keys are rejected (typos must not silently weaken security).
  * The web/API service binds to loopback only unless LAN binding is explicitly enabled.
  * Wildcard and public bind addresses are always rejected.
  * Cloud storage of CCTV footage is not supported and must stay disabled.
  * Secrets are never stored in the config file. Keys that look like secrets must
    instead reference an environment variable through a ``*_env`` key.
"""

from __future__ import annotations

import ipaddress
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

SECRET_KEY_HINTS = ("password", "passwd", "secret", "token", "api_key", "apikey", "credential")
_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")


class ConfigError(ValueError):
    """Raised when configuration is missing, malformed or insecure."""


@dataclass(frozen=True)
class ServerConfig:
    listen_host: str = "127.0.0.1"
    listen_port: int = 8443
    allow_lan_bind: bool = False


@dataclass(frozen=True)
class StorageConfig:
    recordings_dir: Path = Path("data/recordings")
    logs_dir: Path = Path("data/logs")
    retention_days: int = 30
    cloud_storage_enabled: bool = False


@dataclass(frozen=True)
class NotificationConfig:
    enabled: bool = False
    allowed_hosts: tuple[str, ...] = ()


# Only production providers are selectable from configuration. The in-memory mock provider
# exists for tests and is injected explicitly in code; it is deliberately NOT listed here.
CREDENTIAL_PROVIDERS = ("dpapi",)
CAMERA_TRANSPORTS = ("tcp", "rtsp")


@dataclass(frozen=True)
class CameraPolicyConfig:
    """Camera destination policy and connection behaviour.

    ``allowed_networks`` is the authoritative destination allowlist: a camera may only
    be registered or contacted if its address lies inside one of these private networks.
    An empty list means no camera is permitted (fail closed).
    """

    allowed_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    registry_path: Path = Path("data/cameras.json")
    credential_provider: str = "dpapi"
    connect_timeout_seconds: float = 5.0
    max_attempts: int = 3
    backoff_base_seconds: float = 0.5
    backoff_max_seconds: float = 8.0
    # Total wall-clock budget for one connection attempt, measured with a monotonic clock.
    operation_timeout_seconds: float = 30.0
    # "tcp": TCP reachability only (default). "rtsp": additionally probe RTSP OPTIONS and DESCRIBE (no media).
    transport: str = "tcp"
    # Only with transport = "rtsp". Basic sends the password Base64-encoded in clear over plain RTSP. Digest is not implemented.
    rtsp_allow_basic_auth: bool = False
    # Only with transport = "rtsp". Adds SETUP/PLAY/TEARDOWN and requires one valid video frame before a camera can be OPERATIONAL.
    rtsp_verify_media: bool = False


@dataclass(frozen=True)
class HealthPolicyConfig:
    offline_after_failures: int = 3
    event_cooldown_seconds: float = 60.0
    poll_interval_seconds: float = 30.0


EVENT_INTEGRITY_MODES = ("hmac", "chain")


@dataclass(frozen=True)
class DatabaseConfig:
    """SQLite persistence (events, health, token metadata, lifecycle records).

    ``event_integrity``: "hmac" = hash chain plus HMAC with a DPAPI-protected key (default);
    "chain" = unkeyed hash chain (detects accidental or naive edits only).
    """

    path: Path = Path("data/securevision.db")
    event_integrity: str = "hmac"
    hmac_key_path: Path = Path("data/event_hmac_key.dpapi")


@dataclass(frozen=True)
class AuthConfig:
    token_lifetime_days: int = 30
    max_failures: int = 5
    failure_window_seconds: float = 300.0
    cooldown_seconds: float = 300.0


@dataclass(frozen=True)
class RuntimeConfig:
    state_dir: Path = Path("data/run")


@dataclass(frozen=True)
class UiConfig:
    """Local operator UI. Disabled by default. Always bound to the API's loopback host; there is no host setting."""

    enabled: bool = False
    listen_port: int = 8444
    session_idle_minutes: int = 15
    session_absolute_hours: int = 8
    max_sessions: int = 8


@dataclass(frozen=True)
class AppConfig:
    server: ServerConfig = field(default_factory=ServerConfig)
    storage: StorageConfig = field(default_factory=StorageConfig)
    notifications: NotificationConfig = field(default_factory=NotificationConfig)
    cameras: CameraPolicyConfig = field(default_factory=CameraPolicyConfig)
    health: HealthPolicyConfig = field(default_factory=HealthPolicyConfig)
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    auth: AuthConfig = field(default_factory=AuthConfig)
    runtime: RuntimeConfig = field(default_factory=RuntimeConfig)
    ui: UiConfig = field(default_factory=UiConfig)


_KNOWN_SECTIONS = {"server", "storage", "notifications", "cameras", "health", "database", "auth", "runtime", "ui"}
_KNOWN_KEYS = {
    "server": {"listen_host", "listen_port", "allow_lan_bind"},
    "storage": {"recordings_dir", "logs_dir", "retention_days", "cloud_storage_enabled"},
    "notifications": {"enabled", "allowed_hosts"},
    "cameras": {
        "allowed_networks",
        "registry_path",
        "credential_provider",
        "connect_timeout_seconds",
        "max_attempts",
        "backoff_base_seconds",
        "backoff_max_seconds",
        "operation_timeout_seconds",
        "transport",
        "rtsp_allow_basic_auth",
        "rtsp_verify_media",
    },
    "health": {"offline_after_failures", "event_cooldown_seconds", "poll_interval_seconds"},
    "database": {"path", "event_integrity", "hmac_key_path"},
    "auth": {"token_lifetime_days", "max_failures", "failure_window_seconds", "cooldown_seconds"},
    "runtime": {"state_dir"},
    "ui": {"enabled", "listen_port", "session_idle_minutes", "session_absolute_hours", "max_sessions"},
}


_NON_SECRET_KEYS = frozenset({"credential_provider", "token_lifetime_days"})  # a provider name / a number of days


def _check_no_literal_secrets(section: str, values: Mapping[str, Any]) -> None:
    for key, value in values.items():
        lowered = key.lower()
        if key in _NON_SECRET_KEYS:
            continue
        if any(hint in lowered for hint in SECRET_KEY_HINTS) and not lowered.endswith("_env"):
            raise ConfigError(
                f"[{section}].{key} looks like a secret. Do not store secrets in config files; "
                f"use '{key}_env' to name an environment variable instead."
            )
        if isinstance(value, str) and lowered.endswith("_env") and not re.fullmatch(r"[A-Z][A-Z0-9_]*", value):
            raise ConfigError(f"[{section}].{key} must be an environment variable name (A-Z, 0-9, _).")


def _validate_listen_host(host: str, allow_lan: bool) -> str:
    if host in ("0.0.0.0", "::", ""):
        raise ConfigError("Wildcard bind addresses (0.0.0.0, ::) are not permitted. Services must not be exposed.")
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ConfigError(f"server.listen_host must be an IP address, got {host!r}.") from exc
    # Check unspecified and loopback by object, not by string: "0:0:0:0:0:0:0:0" and
    # "::" are the same address and must be treated identically.
    if address.is_unspecified:
        raise ConfigError("Wildcard bind addresses are not permitted. Services must not be exposed.")
    if address.is_loopback:
        return host
    if not allow_lan:
        raise ConfigError(
            "server.listen_host is not loopback. Set allow_lan_bind = true only for a private LAN address."
        )
    if not address.is_private or address.is_global:
        raise ConfigError("Public or non-private bind addresses are never permitted.")
    return host


def _validate_port(port: int) -> int:
    if not isinstance(port, int) or isinstance(port, bool) or not (1024 <= port <= 65535):
        raise ConfigError("server.listen_port must be an integer between 1024 and 65535.")
    return port


def _validate_hosts(hosts: Any) -> tuple[str, ...]:
    if not isinstance(hosts, list):
        raise ConfigError("notifications.allowed_hosts must be a list of hostnames.")
    cleaned: list[str] = []
    for entry in hosts:
        if not isinstance(entry, str) or "*" in entry or "/" in entry or ":" in entry:
            raise ConfigError(f"Invalid notification host {entry!r}: hostnames only, no wildcards, paths or ports.")
        host = entry.strip().lower()
        if not _HOSTNAME_RE.fullmatch(host):
            raise ConfigError(f"Invalid notification host {entry!r}.")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            # An IP literal could point at a LAN device (SSRF). Hostnames only.
            raise ConfigError(f"Notification host {entry!r} must be a hostname, not an IP address.")
        cleaned.append(host)
    return tuple(dict.fromkeys(cleaned))


def _validate_allowed_networks(values: Any) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    if not isinstance(values, list):
        raise ConfigError("cameras.allowed_networks must be a list of CIDR networks.")
    networks = []
    for entry in values:
        if not isinstance(entry, str):
            raise ConfigError("cameras.allowed_networks entries must be strings.")
        try:
            net = ipaddress.ip_network(entry, strict=True)
        except ValueError as exc:
            raise ConfigError(f"Invalid CIDR network {entry!r}.") from exc
        too_broad = net.prefixlen == 0
        too_small = net.num_addresses < 4
        if too_broad or too_small:
            raise ConfigError(f"Network {entry!r} is too broad or too small to be an approved camera network.")
        # Size bounds: an IPv4 allowlist wider than /16 (65k hosts) is an overly broad policy.
        if net.version == 4 and not (16 <= net.prefixlen <= 30):
            raise ConfigError(f"IPv4 camera network {entry!r} must be between /16 and /30.")
        if net.version == 6 and not (48 <= net.prefixlen <= 120):
            raise ConfigError(f"IPv6 camera network {entry!r} must be between /48 and /120.")
        # Python treats documentation and other reserved ranges as "private". For camera LANs only
        # IPv6 unique-local space (fc00::/7) is accepted.
        if net.version == 6 and not net.subnet_of(ipaddress.ip_network("fc00::/7")):
            raise ConfigError(f"IPv6 camera network {entry!r} must be unique-local (fc00::/7).")
        if not net.is_private or net.is_loopback or net.is_unspecified or net.is_multicast:
            raise ConfigError(f"Network {entry!r} is not a private LAN network.")
        networks.append(net)
    return tuple(dict.fromkeys(networks))


def _validate_camera_policy(raw: Mapping[str, Any]) -> CameraPolicyConfig:
    provider = str(raw.get("credential_provider", "dpapi"))
    if provider not in CREDENTIAL_PROVIDERS:
        raise ConfigError(f"cameras.credential_provider must be one of {CREDENTIAL_PROVIDERS}.")

    def number(key: str, default: float, low: float, high: float) -> float:
        value = raw.get(key, default)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not (low <= value <= high):
            raise ConfigError(f"cameras.{key} must be a number from {low} to {high}.")
        return float(value)

    attempts = raw.get("max_attempts", 3)
    if isinstance(attempts, bool) or not isinstance(attempts, int) or not (1 <= attempts <= 5):
        raise ConfigError("cameras.max_attempts must be an integer from 1 to 5.")
    base = number("backoff_base_seconds", 0.5, 0.1, 10.0)
    cap = number("backoff_max_seconds", 8.0, base, 60.0)
    transport = raw.get("transport", "tcp")
    if transport not in CAMERA_TRANSPORTS:
        raise ConfigError(f"cameras.transport must be one of {CAMERA_TRANSPORTS}.")
    basic = raw.get("rtsp_allow_basic_auth", False)
    if not isinstance(basic, bool):
        raise ConfigError("cameras.rtsp_allow_basic_auth must be true or false.")
    if basic and transport != "rtsp":
        raise ConfigError('cameras.rtsp_allow_basic_auth requires cameras.transport = "rtsp".')
    verify_media = raw.get("rtsp_verify_media", False)
    if not isinstance(verify_media, bool):
        raise ConfigError("cameras.rtsp_verify_media must be true or false.")
    if verify_media and transport != "rtsp":
        raise ConfigError('cameras.rtsp_verify_media requires cameras.transport = "rtsp".')
    return CameraPolicyConfig(
        allowed_networks=_validate_allowed_networks(raw.get("allowed_networks", [])),
        registry_path=Path(str(raw.get("registry_path", "data/cameras.json"))),
        credential_provider=provider,
        connect_timeout_seconds=number("connect_timeout_seconds", 5.0, 0.5, 30.0),
        max_attempts=attempts,
        backoff_base_seconds=base,
        backoff_max_seconds=cap,
        operation_timeout_seconds=number("operation_timeout_seconds", 30.0, 1.0, 120.0),
        transport=transport,
        rtsp_allow_basic_auth=basic,
        rtsp_verify_media=verify_media,
    )


def _validate_health_policy(raw: Mapping[str, Any]) -> HealthPolicyConfig:
    offline_after = raw.get("offline_after_failures", 3)
    if isinstance(offline_after, bool) or not isinstance(offline_after, int) or not (1 <= offline_after <= 20):
        raise ConfigError("health.offline_after_failures must be an integer from 1 to 20.")

    def number(key: str, default: float, low: float, high: float) -> float:
        value = raw.get(key, default)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not (low <= value <= high):
            raise ConfigError(f"health.{key} must be a number from {low} to {high}.")
        return float(value)

    return HealthPolicyConfig(
        offline_after_failures=offline_after,
        event_cooldown_seconds=number("event_cooldown_seconds", 60.0, 0.0, 3600.0),
        poll_interval_seconds=number("poll_interval_seconds", 30.0, 1.0, 3600.0),
    )


def _validate_database(raw: Mapping[str, Any]) -> DatabaseConfig:
    mode = raw.get("event_integrity", "hmac")
    if mode not in EVENT_INTEGRITY_MODES:
        raise ConfigError(f"database.event_integrity must be one of {EVENT_INTEGRITY_MODES}.")
    paths = []
    for key, default in (("path", "data/securevision.db"), ("hmac_key_path", "data/event_hmac_key.dpapi")):
        value = raw.get(key, default)
        if not isinstance(value, str) or not value.strip() or "\x00" in value:
            raise ConfigError(f"database.{key} must be a non-empty path string.")
        paths.append(Path(value))
    if paths[0] == paths[1]:
        raise ConfigError("database.path and database.hmac_key_path must differ.")
    return DatabaseConfig(path=paths[0], event_integrity=mode, hmac_key_path=paths[1])


def _validate_auth(raw: Mapping[str, Any]) -> AuthConfig:
    def whole(key: str, default: int, low: int, high: int) -> int:
        value = raw.get(key, default)
        if isinstance(value, bool) or not isinstance(value, int) or not (low <= value <= high):
            raise ConfigError(f"auth.{key} must be an integer from {low} to {high}.")
        return value

    def number(key: str, default: float, low: float, high: float) -> float:
        value = raw.get(key, default)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not (low <= value <= high):
            raise ConfigError(f"auth.{key} must be a number from {low} to {high}.")
        return float(value)

    return AuthConfig(
        token_lifetime_days=whole("token_lifetime_days", 30, 1, 365),
        max_failures=whole("max_failures", 5, 1, 50),
        failure_window_seconds=number("failure_window_seconds", 300.0, 10.0, 86400.0),
        cooldown_seconds=number("cooldown_seconds", 300.0, 10.0, 86400.0),
    )


def _validate_runtime(raw: Mapping[str, Any]) -> RuntimeConfig:
    value = raw.get("state_dir", "data/run")
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ConfigError("runtime.state_dir must be a non-empty path string.")
    return RuntimeConfig(state_dir=Path(value))


def _validate_ui(raw: Mapping[str, Any], api_port: int) -> UiConfig:
    enabled = raw.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ConfigError("ui.enabled must be true or false.")

    def whole(key: str, default: int, low: int, high: int) -> int:
        value = raw.get(key, default)
        if isinstance(value, bool) or not isinstance(value, int) or not (low <= value <= high):
            raise ConfigError(f"ui.{key} must be an integer from {low} to {high}.")
        return value

    port = whole("listen_port", 8444, 1024, 65535)
    idle = whole("session_idle_minutes", 15, 1, 120)
    absolute = whole("session_absolute_hours", 8, 1, 24)
    if idle > absolute * 60:
        raise ConfigError("ui.session_idle_minutes must not exceed ui.session_absolute_hours.")
    if enabled and port == api_port:
        raise ConfigError("ui.listen_port must differ from server.listen_port.")
    return UiConfig(enabled, port, idle, absolute, whole("max_sessions", 8, 1, 64))


def parse_config(data: Mapping[str, Any]) -> AppConfig:
    """Validate a parsed TOML mapping and return an immutable AppConfig."""
    unknown_sections = set(data) - _KNOWN_SECTIONS
    if unknown_sections:
        raise ConfigError(f"Unknown configuration section(s): {sorted(unknown_sections)}")

    sections: dict[str, dict[str, Any]] = {}
    for name in _KNOWN_SECTIONS:
        raw = data.get(name, {})
        if not isinstance(raw, dict):
            raise ConfigError(f"[{name}] must be a table.")
        unknown = set(raw) - _KNOWN_KEYS[name]
        if unknown:
            raise ConfigError(f"Unknown key(s) in [{name}]: {sorted(unknown)}")
        _check_no_literal_secrets(name, raw)
        sections[name] = raw

    srv = sections["server"]
    allow_lan = bool(srv.get("allow_lan_bind", False))
    server = ServerConfig(
        listen_host=_validate_listen_host(str(srv.get("listen_host", "127.0.0.1")), allow_lan),
        listen_port=_validate_port(srv.get("listen_port", 8443)),
        allow_lan_bind=allow_lan,
    )

    sto = sections["storage"]
    retention = sto.get("retention_days", 30)
    if not isinstance(retention, int) or isinstance(retention, bool) or not (1 <= retention <= 365):
        raise ConfigError("storage.retention_days must be an integer from 1 to 365.")
    if sto.get("cloud_storage_enabled", False) is not False:
        raise ConfigError("storage.cloud_storage_enabled must be false. CCTV footage is never stored in the cloud.")
    storage = StorageConfig(
        recordings_dir=Path(str(sto.get("recordings_dir", "data/recordings"))),
        logs_dir=Path(str(sto.get("logs_dir", "data/logs"))),
        retention_days=retention,
        cloud_storage_enabled=False,
    )

    notif = sections["notifications"]
    enabled = bool(notif.get("enabled", False))
    hosts = _validate_hosts(notif.get("allowed_hosts", []))
    if enabled and not hosts:
        raise ConfigError("notifications.enabled requires at least one entry in allowed_hosts.")
    notifications = NotificationConfig(enabled=enabled, allowed_hosts=hosts)

    cameras = _validate_camera_policy(sections["cameras"])
    health = _validate_health_policy(sections["health"])

    return AppConfig(
        server=server,
        storage=storage,
        notifications=notifications,
        cameras=cameras,
        health=health,
        database=_validate_database(sections["database"]),
        auth=_validate_auth(sections["auth"]),
        runtime=_validate_runtime(sections["runtime"]),
        ui=_validate_ui(sections["ui"], server.listen_port),
    )


def load_config(path: Path) -> AppConfig:
    """Load and validate a TOML configuration file."""
    path = Path(path)
    if not path.is_file():
        raise ConfigError(f"Configuration file not found: {path}")
    try:
        with path.open("rb") as handle:
            data = tomllib.load(handle)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Configuration file is not valid TOML: {exc}") from exc
    return parse_config(data)
