"""Secure camera registry.

Responsibilities:
  * Hold the set of approved cameras with metadata, health and timestamps.
  * Enforce destination policy: a camera may only point at an address inside an
    approved private network (``cameras.allowed_networks``).
  * Reject malformed identifiers, addresses, paths, Windows device names and embedded credentials.
  * Store only *credential references* (names), never passwords.
  * Bound resource use (camera count, file size) and serialise access with a lock.

Important: these are configuration-level controls. They decide what the software is
allowed to contact. They do NOT isolate the camera network. Network isolation (VLAN,
switch ACLs, host firewall) is an operating-system and site control; see
docs/WINDOWS_SETUP.md and SECURITY_REQUIREMENTS.md.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import tempfile
import threading
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Mapping

from .paths import write_private_file_mode

# Health vocabulary (see health.py). Health is a single state; the cause is stored separately.
HEALTH_STATES = ("unknown", "connecting", "online", "degraded", "offline", "disabled")
FAILURE_CLASSES = (
    "none",
    "connectivity",
    "authentication",
    "stream",
    "unverified",
    "unauthorized_destination",
    "credential",
)
DEFAULT_RTSP_PORT = 554
DEFAULT_STREAM_PATH = "/"
MAX_CAMERAS = 256
MAX_REGISTRY_BYTES = 1024 * 1024

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_CREDREF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_WINDOWS_RESERVED_RE = re.compile(r"^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$", re.IGNORECASE)
_TEXT_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,64}$")
_FORBIDDEN_IN_URLISH = ("://", "@", "\\")
_Network = ipaddress.IPv4Network | ipaddress.IPv6Network
_IPV6_UNIQUE_LOCAL = ipaddress.ip_network("fc00::/7")


class RegistryError(ValueError):
    """Raised when a camera record violates policy or the registry is inconsistent."""


class DestinationError(RegistryError):
    """Raised when an address is not an approved destination."""


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def validate_ip_destination(
    ip_text: str, allowed_networks: Iterable[_Network]
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Return the approved, normalised address, or raise.

    IPv4-mapped IPv6 addresses (``::ffff:a.b.c.d``) are normalised to the embedded IPv4
    address *before* any check, so the same destination is judged identically whichever
    spelling was used, and a public IPv4 cannot hide inside an IPv6 allowlist entry.
    """
    try:
        address: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(ip_text)
    except (ValueError, TypeError) as exc:
        raise RegistryError(f"Malformed IP address: {ip_text!r}") from exc
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if address.is_unspecified or address.is_loopback or address.is_multicast or address.is_link_local:
        raise DestinationError(f"Destination {address} is not a camera address (unspecified/loopback/multicast/link-local).")
    if address.is_global or not address.is_private:
        raise DestinationError(f"Destination {address} is not a private LAN address.")
    if isinstance(address, ipaddress.IPv6Address) and address not in _IPV6_UNIQUE_LOCAL:
        raise DestinationError(f"Destination {address} is outside unique-local IPv6 space (fc00::/7).")
    if not any(address.version == net.version and address in net for net in allowed_networks):
        raise DestinationError(f"Destination {address} is outside the approved camera networks.")
    return address


def validate_port(port: object) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise RegistryError("RTSP port must be an integer from 1 to 65535.")
    return port


def validate_stream_path(path: object) -> str:
    if not isinstance(path, str) or not path.startswith("/") or len(path) > 128:
        raise RegistryError("Stream path must start with '/' and be at most 128 characters.")
    if any(token in path for token in ("?", "#", "@", "..", "://")) or re.search(r"[\x00-\x20\x7f]", path):
        raise RegistryError("Stream path must not contain query strings, fragments, credentials, traversal or whitespace.")
    return path


def validate_credential_ref(ref: object) -> str:
    """Credential references become file names in the credential store, so they are restricted hard.

    Rejected: path separators, leading/trailing dots, and Windows reserved device names
    (``CON``, ``NUL``, ``COM1`` ... with or without an extension), which Windows resolves to
    devices rather than files.
    """
    if not isinstance(ref, str) or not _CREDREF_RE.fullmatch(ref):
        raise RegistryError("credential_ref must be a plain reference name (letters, digits, '_', '.', '-').")
    if ref.endswith(".") or _WINDOWS_RESERVED_RE.fullmatch(ref):
        raise RegistryError("credential_ref must not be a Windows reserved device name or end with '.'.")
    return ref


def _validate_text(field_name: str, value: object) -> str:
    if not isinstance(value, str) or not _TEXT_RE.fullmatch(value) or value != value.strip():
        raise RegistryError(f"{field_name} must be 1-64 printable characters without leading/trailing spaces.")
    return value


def _validate_urlish_free(field_name: str, value: str) -> None:
    if any(token in value for token in _FORBIDDEN_IN_URLISH):
        raise RegistryError(f"{field_name} must not contain URL, credential or path separator characters.")


def _validate_timestamp(field_name: str, value: object) -> str:
    if not isinstance(value, str):
        raise RegistryError(f"{field_name} must be an ISO-8601 timestamp.")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise RegistryError(f"{field_name} must be an ISO-8601 timestamp.") from exc
    if parsed.tzinfo is None:
        raise RegistryError(f"{field_name} must include a timezone.")
    return value


@dataclass(frozen=True)
class Camera:
    camera_id: str
    display_name: str
    ip: str
    port: int
    stream_path: str
    manufacturer: str
    model: str
    credential_ref: str
    enabled: bool
    health: str
    created_at: str
    updated_at: str
    last_checked_at: str | None = None
    failure_class: str = "none"

    def endpoint(self) -> str:
        """Address for logs. Never includes a path with query data or credentials."""
        return f"{self.ip}:{self.port}"


def _validate_health(value: object) -> str:
    if value not in HEALTH_STATES:
        raise RegistryError(f"health must be one of {HEALTH_STATES}.")
    return value  # type: ignore[return-value]


def _validate_failure_class(value: object) -> str:
    if value not in FAILURE_CLASSES:
        raise RegistryError(f"failure_class must be one of {FAILURE_CLASSES}.")
    return value  # type: ignore[return-value]


def build_camera(data: Mapping[str, object], allowed_networks: Iterable[_Network], now: str) -> Camera:
    """Validate a raw record and return an immutable Camera. Single validation path for add, update and load."""
    allowed_fields = {
        "camera_id", "display_name", "ip", "port", "stream_path", "manufacturer", "model",
        "credential_ref", "enabled", "health", "failure_class", "created_at", "updated_at", "last_checked_at",
    }
    unknown = set(data) - allowed_fields
    if unknown:
        raise RegistryError(f"Unknown camera field(s): {sorted(unknown)}")

    camera_id = data.get("camera_id")
    if not isinstance(camera_id, str) or not _ID_RE.fullmatch(camera_id):
        raise RegistryError("camera_id must be 1-32 chars: lowercase letters, digits, '-' or '_'.")

    ip = data.get("ip")
    if not isinstance(ip, str):
        raise RegistryError("ip must be a string.")
    normalised = validate_ip_destination(ip, allowed_networks)

    stream_path = validate_stream_path(data.get("stream_path", DEFAULT_STREAM_PATH))
    display_name = _validate_text("display_name", data.get("display_name"))
    manufacturer = _validate_text("manufacturer", data.get("manufacturer", "unknown"))
    model = _validate_text("model", data.get("model", "unknown"))
    for name, value in (("display_name", display_name), ("manufacturer", manufacturer), ("model", model)):
        _validate_urlish_free(name, value)

    enabled = data.get("enabled", True)
    if not isinstance(enabled, bool):
        raise RegistryError("enabled must be true or false.")

    created = _validate_timestamp("created_at", data.get("created_at", now))
    updated = _validate_timestamp("updated_at", data.get("updated_at", now))
    last_checked = data.get("last_checked_at")
    if last_checked is not None:
        last_checked = _validate_timestamp("last_checked_at", last_checked)

    return Camera(
        camera_id=camera_id,
        display_name=display_name,
        ip=str(normalised),
        port=validate_port(data.get("port", DEFAULT_RTSP_PORT)),
        stream_path=stream_path,
        manufacturer=manufacturer,
        model=model,
        credential_ref=validate_credential_ref(data.get("credential_ref")),
        enabled=enabled,
        health=_validate_health(data.get("health", "unknown")),
        failure_class=_validate_failure_class(data.get("failure_class", "none")),
        created_at=created,
        updated_at=updated,
        last_checked_at=last_checked,
    )


class CameraRegistry:
    """Registry with validated mutation, bounded size, lock-protected access and atomic persistence."""

    def __init__(self, allowed_networks: Iterable[_Network], clock: Callable[[], str] = utc_now) -> None:
        self._networks = tuple(allowed_networks)
        self._clock = clock
        self._cameras: dict[str, Camera] = {}
        self._lock = threading.RLock()

    # ----- queries -----
    def get(self, camera_id: str) -> Camera:
        with self._lock:
            try:
                return self._cameras[camera_id]
            except KeyError as exc:
                raise RegistryError(f"Unknown camera_id {camera_id!r}.") from None

    def list(self) -> list[Camera]:
        with self._lock:
            return sorted(self._cameras.values(), key=lambda c: c.camera_id)

    def __len__(self) -> int:
        with self._lock:
            return len(self._cameras)

    # ----- mutation -----
    def add(self, data: Mapping[str, object]) -> Camera:
        with self._lock:
            if len(self._cameras) >= MAX_CAMERAS:
                raise RegistryError(f"Camera limit of {MAX_CAMERAS} reached.")
            now = self._clock()
            camera = build_camera({"created_at": now, "updated_at": now, **data}, self._networks, now)
            if camera.camera_id in self._cameras:
                raise RegistryError(f"Duplicate camera_id {camera.camera_id!r}.")
            self._cameras[camera.camera_id] = camera
            return camera

    def update(self, camera_id: str, changes: Mapping[str, object]) -> Camera:
        with self._lock:
            current = self.get(camera_id)
            if "camera_id" in changes or "created_at" in changes:
                raise RegistryError("camera_id and created_at are immutable.")
            now = self._clock()
            merged = {**asdict(current), **changes, "updated_at": now}
            updated = build_camera(merged, self._networks, now)
            self._cameras[camera_id] = updated
            return updated

    def remove(self, camera_id: str) -> None:
        with self._lock:
            self.get(camera_id)
            del self._cameras[camera_id]

    def set_health(self, camera_id: str, health: str, failure_class: str = "none") -> Camera:
        """Record a health observation. Does not change updated_at (configuration did not change)."""
        with self._lock:
            current = self.get(camera_id)
            updated = replace(
                current,
                health=_validate_health(health),
                failure_class=_validate_failure_class(failure_class),
                last_checked_at=self._clock(),
            )
            self._cameras[camera_id] = updated
            return updated

    # ----- persistence -----
    def to_document(self) -> dict[str, object]:
        with self._lock:
            return {"schema_version": 1, "cameras": [asdict(c) for c in self.list()]}

    def save(self, path: Path) -> None:
        """Atomically write the registry. The file holds credential references only."""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            payload = json.dumps(self.to_document(), indent=2, sort_keys=True)
        if len(payload.encode("utf-8")) > MAX_REGISTRY_BYTES:
            raise RegistryError("Camera registry exceeds the maximum permitted size.")
        fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".cameras_", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            write_private_file_mode(Path(tmp_name))
            os.replace(tmp_name, path)
        except BaseException:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    @classmethod
    def load(
        cls,
        path: Path,
        allowed_networks: Iterable[_Network],
        clock: Callable[[], str] = utc_now,
    ) -> "CameraRegistry":
        """Load and re-validate every record. A tampered file cannot add an unapproved camera."""
        registry = cls(allowed_networks, clock=clock)
        path = Path(path)
        if not path.exists():
            return registry
        if path.stat().st_size > MAX_REGISTRY_BYTES:
            raise RegistryError("Camera registry file exceeds the maximum permitted size.")
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            raise RegistryError(f"Camera registry is unreadable or corrupt: {path}") from None
        if not isinstance(document, dict) or document.get("schema_version") != 1:
            raise RegistryError("Unsupported camera registry schema.")
        records = document.get("cameras")
        if not isinstance(records, list):
            raise RegistryError("Camera registry 'cameras' must be a list.")
        if len(records) > MAX_CAMERAS:
            raise RegistryError(f"Camera registry holds more than {MAX_CAMERAS} entries.")
        for record in records:
            if not isinstance(record, dict):
                raise RegistryError("Each camera record must be an object.")
            camera = build_camera(record, registry._networks, clock())
            if camera.camera_id in registry._cameras:
                raise RegistryError(f"Duplicate camera_id {camera.camera_id!r} in registry file.")
            registry._cameras[camera.camera_id] = camera
        return registry
