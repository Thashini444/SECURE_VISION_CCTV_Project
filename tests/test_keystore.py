import os
import tempfile
import unittest
from pathlib import Path

from securevision.keystore import KEY_BYTES, IntegrityKeyError, create_key, load_key


def fake_protect(data: bytes) -> bytes:
    return bytes(b ^ 0xA5 for b in data)[::-1] + b"FAKE"


def fake_unprotect(blob: bytes) -> bytes:
    if not blob.endswith(b"FAKE"):
        raise ValueError("bad blob")
    return bytes(b ^ 0xA5 for b in blob[:-4][::-1])


class KeystoreTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = Path(self._tmp.name) / "key.dpapi"

    def test_round_trip(self):
        create_key(self.path, fake_protect)
        key = load_key(self.path, fake_unprotect)
        self.assertEqual(len(key), KEY_BYTES)
        self.assertNotIn(key, self.path.read_bytes())

    def test_missing_key_fails_closed(self):
        with self.assertRaises(IntegrityKeyError):
            load_key(self.path, fake_unprotect)

    def test_refuses_to_overwrite(self):
        create_key(self.path, fake_protect)
        before = self.path.read_bytes()
        with self.assertRaises(IntegrityKeyError):
            create_key(self.path, fake_protect)
        self.assertEqual(self.path.read_bytes(), before)

    def test_tampered_or_garbage_blob_fails_closed(self):
        create_key(self.path, fake_protect)
        self.path.write_bytes(b"garbage")
        with self.assertRaises(IntegrityKeyError):
            load_key(self.path, fake_unprotect)
        self.path.write_bytes(b"")
        with self.assertRaises(IntegrityKeyError):
            load_key(self.path, fake_unprotect)

    def test_wrong_length_fails_closed(self):
        self.path.write_bytes(fake_protect(b"short"))
        with self.assertRaises(IntegrityKeyError):
            load_key(self.path, fake_unprotect)

    def test_unusable_protect_result_rejected_and_no_file_left(self):
        with self.assertRaises(IntegrityKeyError):
            create_key(self.path, lambda data: data)  # "protection" that leaks the key
        self.assertFalse(self.path.exists())
        self.assertEqual(list(Path(self._tmp.name).iterdir()), [])

    @unittest.skipUnless(os.name == "nt", "real DPAPI requires Windows")
    def test_real_dpapi_round_trip_and_tamper(self):
        create_key(self.path)
        key = load_key(self.path)
        self.assertEqual(len(key), KEY_BYTES)
        self.assertNotIn(key, self.path.read_bytes())
        blob = bytearray(self.path.read_bytes())
        blob[len(blob) // 2] ^= 0xFF
        self.path.write_bytes(bytes(blob))
        with self.assertRaises(IntegrityKeyError):
            load_key(self.path)

    @unittest.skipIf(os.name == "nt", "off-Windows behaviour")
    def test_off_windows_refuses_default_dpapi(self):
        with self.assertRaises(IntegrityKeyError):
            create_key(self.path)


if __name__ == "__main__":
    unittest.main()
