"""Read-only adapter from controller state to the API's DataSource protocol.

Every view is built explicitly. ``credential_ref`` is never included, and evidence
passes through the redactor when events are written.
"""

from __future__ import annotations

from dataclasses import asdict

from .cameras import CameraRegistry, RegistryError
from .events import EventStore
from .health import CameraHealthMonitor


class ControllerDataSource:
    def __init__(self, registry: CameraRegistry, monitor: CameraHealthMonitor, events: EventStore) -> None:
        self._registry = registry
        self._monitor = monitor
        self._events = events

    def _camera_view(self, camera_id: str) -> dict[str, object]:
        camera = self._registry.get(camera_id)
        raw = asdict(camera)
        raw.pop("credential_ref", None)  # reference names are internal; never served
        raw.pop("ip", None)
        raw.pop("port", None)
        raw.pop("stream_path", None)
        raw["endpoint"] = camera.endpoint()  # the operator needs the address; the stream path stays internal
        return raw

    def list_cameras(self) -> list[dict[str, object]]:
        return [self._camera_view(c.camera_id) for c in self._registry.list()]

    def get_camera(self, camera_id: str) -> dict[str, object] | None:
        try:
            return self._camera_view(camera_id)
        except RegistryError:
            return None

    def get_health(self, camera_id: str) -> dict[str, object] | None:
        try:
            camera = self._registry.get(camera_id)
        except RegistryError:
            return None
        snapshot = self._monitor.snapshot(camera_id)
        return {"camera_id": camera_id, "failure_class": camera.failure_class, "last_checked_at": camera.last_checked_at, **snapshot}

    def list_events(self, limit: int) -> list[dict[str, object]]:
        return [event.to_record() for event in self._events.recent(limit)]
