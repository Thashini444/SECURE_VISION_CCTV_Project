import logging
import os
import stat
import tempfile
import unittest
from pathlib import Path

from securevision.logging_setup import LOG_FILE_NAME, setup_logging
from securevision.paths import PathSafetyError, ensure_private_dir, resolve_within
from securevision.redaction import MASK, redact


class RedactionTests(unittest.TestCase):
    def test_url_credentials_masked(self):
        out = redact("connecting to rtsp://admin:S3cret!@192.168.10.21:554/stream1")
        self.assertNotIn("S3cret", out)
        self.assertIn("rtsp://admin:", out)
        self.assertIn("@192.168.10.21:554/stream1", out)

    def test_key_value_secrets_masked(self):
        out = redact("login password=hunter2 token: abc.def.ghi api_key='xyz' user=bob")
        self.assertNotIn("hunter2", out)
        self.assertNotIn("abc.def.ghi", out)
        self.assertNotIn("xyz", out)
        self.assertIn("user=bob", out)
        self.assertIn(MASK, out)

    def test_authorization_header_masked(self):
        out = redact("Authorization: Bearer eyJhbGciOi.payload.sig")
        self.assertNotIn("eyJhbGciOi", out)

    def test_plain_text_untouched(self):
        self.assertEqual(redact("camera 3 motion detected at 10:42"), "camera 3 motion detected at 10:42")


class PathTests(unittest.TestCase):
    def test_traversal_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(PathSafetyError):
                resolve_within(root, "../outside")
            with self.assertRaises(PathSafetyError):
                resolve_within(root, "/etc")
            self.assertEqual(resolve_within(root, "data/recordings"), (root / "data/recordings").resolve())

    @unittest.skipIf(os.name == "nt", "symlink creation needs privileges on Windows")
    def test_symlink_escape_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            outside = Path(tmp) / "outside"
            root.mkdir()
            outside.mkdir()
            (root / "link").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(PathSafetyError):
                resolve_within(root, "link/file.bin")

    @unittest.skipIf(os.name == "nt", "POSIX mode bits not applicable on Windows")
    def test_private_dir_permissions_posix(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = ensure_private_dir(Path(tmp) / "rec")
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)


class LoggingTests(unittest.TestCase):
    def test_file_log_is_redacted_and_local(self):
        with tempfile.TemporaryDirectory() as tmp:
            logger = setup_logging(Path(tmp) / "logs", level=logging.DEBUG)
            logger.info("open rtsp://viewer:TopSecret@10.0.0.5/live password=ZZZ")
            for h in logger.handlers:
                h.flush()
            text = (Path(tmp) / "logs" / LOG_FILE_NAME).read_text(encoding="utf-8")
            self.assertNotIn("TopSecret", text)
            self.assertNotIn("ZZZ", text)
            self.assertIn(MASK, text)
            # Only local handlers are attached: file and console, no network handlers.
            names = {type(h).__name__ for h in logger.handlers}
            self.assertEqual(names, {"RotatingFileHandler", "StreamHandler"})
            for h in list(logger.handlers):
                logger.removeHandler(h)
                h.close()


if __name__ == "__main__":
    unittest.main()
