import ipaddress
import json
import tempfile
import unittest
from pathlib import Path

from securevision.cameras import CameraRegistry, DestinationError, RegistryError, validate_ip_destination

NET = (ipaddress.ip_network("192.168.10.0/24"),)
T0 = "2026-12-18T08:00:00+00:00"
T1 = "2026-12-18T09:00:00+00:00"


def fixed_clock(*values):
    it = iter(values)
    last = [values[-1]]

    def clock():
        try:
            last[0] = next(it)
        except StopIteration:
            pass
        return last[0]

    return clock


def cam(**overrides):
    base = {
        "camera_id": "lobby-01",
        "display_name": "Lobby entrance",
        "ip": "192.168.10.21",
        "port": 554,
        "stream_path": "/Streaming/Channels/101",
        "manufacturer": "ExampleCorp",
        "model": "DC-2100",
        "credential_ref": "lobby-01-admin",
        "enabled": True,
    }
    base.update(overrides)
    return base


class DestinationTests(unittest.TestCase):
    def test_approved_address_accepted(self):
        self.assertEqual(str(validate_ip_destination("192.168.10.21", NET)), "192.168.10.21")

    def test_outside_approved_network_rejected(self):
        with self.assertRaises(DestinationError):
            validate_ip_destination("192.168.20.5", NET)

    def test_public_loopback_and_special_addresses_rejected(self):
        for ip in ("8.8.8.8", "127.0.0.1", "0.0.0.0", "::", "169.254.1.1", "224.0.0.5", "::1"):
            with self.subTest(ip=ip), self.assertRaises(DestinationError):
                validate_ip_destination(ip, NET + (ipaddress.ip_network("::/0", strict=False),) if ":" in ip else NET)

    def test_malformed_addresses_rejected(self):
        for ip in ("192.168.10", "192.168.10.256", "not-an-ip", "", None, "192.168.10.1/24"):
            with self.subTest(ip=ip), self.assertRaises(RegistryError):
                validate_ip_destination(ip, NET)  # type: ignore[arg-type]


class RegistryTests(unittest.TestCase):
    def test_add_and_get_with_metadata_and_timestamps(self):
        reg = CameraRegistry(NET, clock=fixed_clock(T0))
        c = reg.add(cam())
        self.assertEqual(reg.get("lobby-01"), c)
        self.assertEqual((c.created_at, c.updated_at), (T0, T0))
        self.assertEqual(c.health, "unknown")
        self.assertTrue(c.enabled)
        self.assertEqual(c.manufacturer, "ExampleCorp")

    def test_duplicate_identifier_rejected(self):
        reg = CameraRegistry(NET, clock=fixed_clock(T0))
        reg.add(cam())
        with self.assertRaises(RegistryError):
            reg.add(cam(ip="192.168.10.22"))

    def test_invalid_identifiers_rejected(self):
        reg = CameraRegistry(NET, clock=fixed_clock(T0))
        for bad in ("Lobby", "../x", "a b", "", "x" * 33, "-lead"):
            with self.subTest(camera_id=bad), self.assertRaises(RegistryError):
                reg.add(cam(camera_id=bad))

    def test_unapproved_destination_rejected_on_add(self):
        reg = CameraRegistry(NET, clock=fixed_clock(T0))
        with self.assertRaises(DestinationError):
            reg.add(cam(ip="10.0.0.5"))
        self.assertEqual(len(reg), 0)

    def test_empty_allowlist_permits_no_camera(self):
        reg = CameraRegistry((), clock=fixed_clock(T0))
        with self.assertRaises(DestinationError):
            reg.add(cam())

    def test_embedded_credentials_and_urls_rejected(self):
        reg = CameraRegistry(NET, clock=fixed_clock(T0))
        bad_cases = [
            {"stream_path": "/live?user=admin&password=x"},
            {"stream_path": "rtsp://admin:pw@192.168.10.21/live"},
            {"stream_path": "/a/../../etc"},
            {"stream_path": "/live#frag"},
            {"stream_path": "live"},
            {"credential_ref": "admin:pass"},
            {"credential_ref": "admin@host"},
            {"credential_ref": "rtsp://x"},
            {"model": "admin@DC"},
            {"display_name": "rtsp://user:pw@cam"},
            {"port": 0},
            {"port": 70000},
            {"port": True},
            {"health": "hacked"},
            {"enabled": "yes"},
            {"unexpected_field": 1},
        ]
        for extra in bad_cases:
            with self.subTest(extra=extra), self.assertRaises(RegistryError):
                reg.add(cam(**extra))

    def test_missing_credential_ref_rejected(self):
        reg = CameraRegistry(NET, clock=fixed_clock(T0))
        data = cam()
        del data["credential_ref"]
        with self.assertRaises(RegistryError):
            reg.add(data)

    def test_update_changes_timestamp_and_revalidates(self):
        reg = CameraRegistry(NET, clock=fixed_clock(T0, T1))
        reg.add(cam())
        updated = reg.update("lobby-01", {"enabled": False})
        self.assertFalse(updated.enabled)
        self.assertEqual(updated.created_at, T0)
        self.assertEqual(updated.updated_at, T1)
        with self.assertRaises(DestinationError):
            reg.update("lobby-01", {"ip": "10.9.9.9"})
        with self.assertRaises(RegistryError):
            reg.update("lobby-01", {"camera_id": "other"})

    def test_set_health_records_check_time(self):
        reg = CameraRegistry(NET, clock=fixed_clock(T0, T1))
        reg.add(cam())
        c = reg.set_health("lobby-01", "online")
        self.assertEqual(c.health, "online")
        self.assertEqual(c.last_checked_at, T1)
        self.assertEqual(c.updated_at, T0)  # health observation is not a config change
        with self.assertRaises(RegistryError):
            reg.set_health("lobby-01", "pwned")

    def test_remove_and_unknown_lookup(self):
        reg = CameraRegistry(NET, clock=fixed_clock(T0))
        reg.add(cam())
        reg.remove("lobby-01")
        with self.assertRaises(RegistryError):
            reg.get("lobby-01")


class PersistenceTests(unittest.TestCase):
    def test_round_trip_and_no_secret_material_on_disk(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cameras.json"
            reg = CameraRegistry(NET, clock=fixed_clock(T0))
            reg.add(cam())
            reg.save(path)
            text = path.read_text(encoding="utf-8")
            self.assertIn("lobby-01-admin", text)  # reference only
            self.assertNotIn("password", text.lower())
            loaded = CameraRegistry.load(path, NET, clock=fixed_clock(T1))
            self.assertEqual(loaded.get("lobby-01"), reg.get("lobby-01"))

    def test_tampered_file_with_unapproved_ip_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cameras.json"
            reg = CameraRegistry(NET, clock=fixed_clock(T0))
            reg.add(cam())
            reg.save(path)
            doc = json.loads(path.read_text(encoding="utf-8"))
            doc["cameras"][0]["ip"] = "8.8.8.8"
            path.write_text(json.dumps(doc), encoding="utf-8")
            with self.assertRaises(DestinationError):
                CameraRegistry.load(path, NET)

    def test_corrupt_or_wrong_schema_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cameras.json"
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(RegistryError):
                CameraRegistry.load(path, NET)
            path.write_text(json.dumps({"schema_version": 9, "cameras": []}), encoding="utf-8")
            with self.assertRaises(RegistryError):
                CameraRegistry.load(path, NET)

    def test_missing_file_loads_empty_registry(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(len(CameraRegistry.load(Path(tmp) / "none.json", NET)), 0)

    def test_duplicate_in_file_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cameras.json"
            record = {**cam(), "created_at": T0, "updated_at": T0, "health": "unknown", "last_checked_at": None}
            path.write_text(json.dumps({"schema_version": 1, "cameras": [record, record]}), encoding="utf-8")
            with self.assertRaises(RegistryError):
                CameraRegistry.load(path, NET)


if __name__ == "__main__":
    unittest.main()
