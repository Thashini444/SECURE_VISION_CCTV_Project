import os
import unittest

from securevision.credentials import (
    CredentialUnavailable,
    DpapiCredentialProvider,
    MockCredentialProvider,
    build_provider,
)
from securevision.cameras import RegistryError


class MockProviderTests(unittest.TestCase):
    def setUp(self):
        self.provider = MockCredentialProvider({"lobby-01-admin": ("admin", "S3cret-Value!")})

    def test_returns_credential_for_known_reference(self):
        cred = self.provider.get("lobby-01-admin")
        self.assertEqual(cred.username, "admin")
        self.assertEqual(cred.password, "S3cret-Value!")

    def test_unknown_reference_fails_closed(self):
        with self.assertRaises(CredentialUnavailable):
            self.provider.get("missing-ref")

    def test_malformed_reference_rejected(self):
        for bad in ("admin:pw", "../x", "rtsp://x", ""):
            with self.subTest(ref=bad), self.assertRaises((CredentialUnavailable, RegistryError)):
                self.provider.get(bad)

    def test_password_never_in_repr_or_str(self):
        cred = self.provider.get("lobby-01-admin")
        for rendering in (repr(cred), str(cred), f"{cred}", repr([cred])):
            self.assertNotIn("S3cret", rendering)
            self.assertIn("REDACTED", rendering)

    def test_password_not_in_exception_text(self):
        provider = MockCredentialProvider({"ok-ref": ("u", "PW-SHOULD-NOT-LEAK")})
        try:
            provider.get("other-ref")
        except CredentialUnavailable as exc:
            self.assertNotIn("PW-SHOULD-NOT-LEAK", str(exc))

    def test_credential_is_immutable(self):
        cred = self.provider.get("lobby-01-admin")
        with self.assertRaises(Exception):
            cred.username = "root"  # type: ignore[misc]

    def test_invalid_reference_in_constructor_rejected(self):
        with self.assertRaises(RegistryError):
            MockCredentialProvider({"bad ref!": ("u", "p")})


class DpapiProviderTests(unittest.TestCase):
    def test_refuses_to_run_off_windows(self):
        if os.name == "nt":
            self.skipTest("Windows host: DPAPI guard does not apply")
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(CredentialUnavailable):
            DpapiCredentialProvider(Path(tmp) / "store")

    def test_build_provider_fails_closed_for_unknown_or_mock_names(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            for name in ("mock", "plaintext", "env", ""):
                with self.subTest(name=name), self.assertRaises(CredentialUnavailable):
                    build_provider(name, Path(tmp))


if __name__ == "__main__":
    unittest.main()
