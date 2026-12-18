"""Regression tests for defects confirmed in the Phase 02 security review (docs/SECURITY_REVIEW_PHASE02.md)."""

import ipaddress
import re
import tempfile
import threading
import unittest
from pathlib import Path

from securevision.cameras import MAX_CAMERAS, MAX_REGISTRY_BYTES, CameraRegistry, DestinationError, RegistryError, validate_credential_ref, validate_ip_destination
from securevision.config import CREDENTIAL_PROVIDERS, ConfigError, parse_config
from securevision.credentials import CredentialUnavailable, MockCredentialProvider, build_provider

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "securevision"
NET = (ipaddress.ip_network("192.168.10.0/24"),)


class ProductionMockBoundaryTests(unittest.TestCase):
    """Task 1: production configuration must not be able to activate mock credentials."""

    def test_mock_not_in_provider_schema(self):
        self.assertNotIn("mock", CREDENTIAL_PROVIDERS)
        self.assertEqual(CREDENTIAL_PROVIDERS, ("dpapi",))

    def test_configuration_cannot_select_mock(self):
        with self.assertRaises(ConfigError):
            parse_config({"cameras": {"credential_provider": "mock"}})

    def test_factory_cannot_produce_mock(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(CredentialUnavailable):
                build_provider("mock", Path(tmp))

    def test_default_configuration_selects_dpapi(self):
        self.assertEqual(parse_config({}).cameras.credential_provider, "dpapi")

    def test_example_configuration_does_not_reference_mock_as_a_value(self):
        text = (ROOT / "config" / "securevision.example.toml").read_text(encoding="utf-8")
        for line in text.splitlines():
            if line.strip().startswith("credential_provider"):
                self.assertNotIn("mock", line)

    def test_mock_provider_still_available_for_injection(self):
        provider = MockCredentialProvider({"lobby-01-admin": ("admin", "x")})
        self.assertEqual(provider.get("lobby-01-admin").username, "admin")


class WindowsDeviceNameTests(unittest.TestCase):
    """Confirmed defect: 'CON' and 'nul' were accepted; Windows resolves CON.bin to a device."""

    def test_reserved_device_names_rejected(self):
        for name in ("CON", "con", "PRN", "AUX", "NUL", "nul", "COM1", "com9", "LPT1", "lpt9", "CON.bak", "nul.txt", "COM1.cfg"):
            with self.subTest(name=name), self.assertRaises(RegistryError):
                validate_credential_ref(name)

    def test_names_that_only_contain_reserved_words_are_allowed(self):
        for name in ("console", "nulled-cam", "com-admin", "auxiliary1", "lobby.nul"):
            with self.subTest(name=name):
                self.assertEqual(validate_credential_ref(name), name)

    def test_trailing_dot_rejected(self):
        with self.assertRaises(RegistryError):
            validate_credential_ref("lobby.")

    def test_path_separators_and_traversal_rejected(self):
        for name in ("../x", "a/b", "a\\b", "..", "a..", ".hidden", "C:x"):
            with self.subTest(name=name), self.assertRaises(RegistryError):
                validate_credential_ref(name)


class AllowlistBreadthTests(unittest.TestCase):
    """Confirmed defect: 10.0.0.0/8 was accepted as a camera network (over 16 million addresses)."""

    def test_overly_broad_ipv4_networks_rejected(self):
        for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/15"):
            with self.subTest(net=net), self.assertRaises(ConfigError):
                parse_config({"cameras": {"allowed_networks": [net]}})

    def test_ipv4_bounds_inclusive(self):
        parse_config({"cameras": {"allowed_networks": ["10.20.0.0/16"]}})
        parse_config({"cameras": {"allowed_networks": ["192.168.10.0/30"]}})
        with self.assertRaises(ConfigError):
            parse_config({"cameras": {"allowed_networks": ["192.168.10.0/31"]}})

    def test_ipv6_bounds(self):
        parse_config({"cameras": {"allowed_networks": ["fd00:10::/48"]}})
        with self.assertRaises(ConfigError):
            parse_config({"cameras": {"allowed_networks": ["fd00::/47"]}})
        with self.assertRaises(ConfigError):
            parse_config({"cameras": {"allowed_networks": ["fd00::/121"]}})

    def test_public_ipv6_network_rejected(self):
        with self.assertRaises(ConfigError):
            parse_config({"cameras": {"allowed_networks": ["2001:db8::/48"]}})  # documentation range is not private


class IpDestinationTests(unittest.TestCase):
    """Confirmed defect: IPv4-mapped IPv6 was judged by a different rule than the IPv4 it contains."""

    def test_mapped_address_normalised_and_accepted_under_ipv4_allowlist(self):
        self.assertEqual(str(validate_ip_destination("::ffff:192.168.10.21", NET)), "192.168.10.21")

    def test_mapped_public_address_refused_even_with_ipv6_allowlist(self):
        ipv6_wide = (ipaddress.ip_network("::ffff:0:0/96"),)
        with self.assertRaises(DestinationError):
            validate_ip_destination("::ffff:8.8.8.8", ipv6_wide)

    def test_mapped_loopback_and_link_local_refused(self):
        for ip in ("::ffff:127.0.0.1", "::ffff:169.254.10.10"):
            with self.subTest(ip=ip), self.assertRaises(DestinationError):
                validate_ip_destination(ip, (ipaddress.ip_network("192.168.0.0/16"),))

    def test_special_addresses_refused(self):
        bad = ["0.0.0.0", "::", "127.0.0.1", "::1", "169.254.1.1", "fe80::1", "224.0.0.5", "ff02::1", "8.8.8.8", "2001:4860::8888"]
        allowed = (ipaddress.ip_network("192.168.0.0/16"), ipaddress.ip_network("fd00::/8"))
        for ip in bad:
            with self.subTest(ip=ip), self.assertRaises((DestinationError, RegistryError)):
                validate_ip_destination(ip, allowed)

    def test_registry_stores_normalised_address(self):
        reg = CameraRegistry(NET, clock=lambda: "2026-12-18T08:00:00+00:00")
        camera = reg.add({"camera_id": "lobby-01", "display_name": "Lobby", "ip": "::ffff:192.168.10.21", "credential_ref": "lobby-01-admin"})
        self.assertEqual(camera.ip, "192.168.10.21")


class RegistryResourceTests(unittest.TestCase):
    """Confirmed defect: no camera-count or file-size bound (resource exhaustion)."""

    def test_camera_count_is_bounded(self):
        reg = CameraRegistry(NET, clock=lambda: "2026-12-18T08:00:00+00:00")
        for i in range(MAX_CAMERAS):
            reg.add({"camera_id": f"cam-{i:03d}", "display_name": f"Cam {i}", "ip": f"192.168.10.{(i % 250) + 1}", "credential_ref": f"ref-{i}"})
        with self.assertRaises(RegistryError):
            reg.add({"camera_id": "one-too-many", "display_name": "x", "ip": "192.168.10.250", "credential_ref": "ref-x"})

    def test_oversized_registry_file_rejected_before_parsing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cameras.json"
            path.write_bytes(b"{" + b" " * (MAX_REGISTRY_BYTES + 10))
            with self.assertRaises(RegistryError):
                CameraRegistry.load(path, NET)

    def test_registry_file_with_too_many_entries_rejected(self):
        import json

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cameras.json"
            records = [{"camera_id": f"c{i}", "display_name": "x", "ip": "192.168.10.9", "credential_ref": "r"} for i in range(MAX_CAMERAS + 1)]
            path.write_text(json.dumps({"schema_version": 1, "cameras": records}), encoding="utf-8")
            with self.assertRaises(RegistryError):
                CameraRegistry.load(path, NET)

    def test_concurrent_adds_are_consistent(self):
        reg = CameraRegistry(NET, clock=lambda: "2026-12-18T08:00:00+00:00")
        errors = []

        def add(i):
            try:
                reg.add({"camera_id": f"cam-{i:03d}", "display_name": f"Cam {i}", "ip": "192.168.10.50", "credential_ref": f"ref-{i}"})
            except RegistryError as exc:
                errors.append(str(exc))

        threads = [threading.Thread(target=add, args=(i,)) for i in range(40)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(10)
        self.assertEqual(errors, [])
        self.assertEqual(len(reg), 40)


class SecretChainingTests(unittest.TestCase):
    """Hardening: credential failures must not chain the underlying exception (which may echo data)."""

    def test_mock_failure_does_not_chain_cause(self):
        provider = MockCredentialProvider({})
        with self.assertRaises(CredentialUnavailable) as ctx:
            provider.get("lobby-01-admin")
        self.assertIsNone(ctx.exception.__cause__)
        self.assertTrue(ctx.exception.__suppress_context__)

    def test_dpapi_source_uses_chainless_raises(self):
        source = (SRC / "credentials.py").read_text(encoding="utf-8")
        self.assertGreaterEqual(source.count("from None"), 3)
        get_body = source.split("def get(self, ref: str) -> Credential:", 2)[2].split("def store", 1)[0]
        self.assertNotIn("from exc", get_body, "DPAPI get() must not chain the underlying decoder error")

    def test_credential_equality_does_not_involve_password(self):
        from securevision.credentials import Credential

        a = Credential(username="admin", _password="one")
        b = Credential(username="admin", _password="two")
        self.assertEqual(a, b)  # password excluded from comparison: no password-dependent equality semantics


class StaticGuardTests(unittest.TestCase):
    """Guardrails on source contents. These detect accidental inclusion; they do not prove absence."""

    FORBIDDEN_CAPABILITIES = (
        "upnp", "natpmp", "nat-pmp", "pcp_", "portmap", "miniupnp",  # automatic port forwarding
        "urllib.request", "http.client.HTTPSConnection", "requests.", "httpx", "aiohttp",  # outbound HTTP clients
        "smtplib", "ftplib", "boto", "googleapis", "azure.", "amazonaws", "dropbox",  # cloud / external services
        "Access-Control-Allow-Origin", "Access-Control-Allow-",  # permissive CORS
    )

    def test_no_forbidden_capabilities_in_source(self):
        hits = []
        for path in SRC.glob("*.py"):
            text = path.read_text(encoding="utf-8").lower()
            for token in self.FORBIDDEN_CAPABILITIES:
                if token.lower() in text:
                    hits.append(f"{path.name}: {token}")
        self.assertEqual(hits, [])

    def test_no_bare_wildcard_bind_literal_in_source(self):
        for path in SRC.glob("*.py"):
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"""["']0\.0\.0\.0["']\s*,\s*\d""", text), path.name)


if __name__ == "__main__":
    unittest.main()
