import tempfile
import unittest
from pathlib import Path

from securevision.doctor import run_checks

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "config" / "securevision.example.toml"


class DoctorTests(unittest.TestCase):
    def test_example_config_passes_all_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            (project / "config").mkdir()
            (project / "config" / "example.toml").write_text(EXAMPLE.read_text(encoding="utf-8"), encoding="utf-8")
            results = run_checks(project / "config" / "example.toml", project)
            failed = [r for r in results if not r.passed]
            self.assertEqual(failed, [], msg=[f"{r.name}: {r.detail}" for r in failed])
            names = {r.name for r in results}
            self.assertTrue({"python_version", "config_valid", "bind_address", "cloud_storage_disabled",
                             "recordings_dir", "logs_dir"} <= names)

    def test_insecure_config_fails_doctor(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            bad = project / "bad.toml"
            bad.write_text('[server]\nlisten_host = "0.0.0.0"\n', encoding="utf-8")
            results = run_checks(bad, project)
            cfg = next(r for r in results if r.name == "config_valid")
            self.assertFalse(cfg.passed)
            self.assertFalse(any(r.name == "recordings_dir" for r in results))


if __name__ == "__main__":
    unittest.main()
