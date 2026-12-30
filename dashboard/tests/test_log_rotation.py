import gzip
import tempfile
import unittest
from pathlib import Path

from log_reader import read_log


class LogRotationTests(unittest.TestCase):

    def test_retained_archives(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "security_alerts.log"

            def event(second):
                return (
                    f"[2026-12-30 10:00:{second:02d}] "
                    "[ALERT] Modbus Policy Violation "
                    "| Source: 127.0.0.1\n"
                )

            with gzip.open(str(path) + ".2.gz", "wt") as archive:
                archive.write(event(1))

            Path(str(path) + ".1").write_text(event(2))

            path.write_text(event(3))

            report = read_log(path, "ALERT")

            self.assertEqual(report["status"], "available")
            self.assertEqual(report["total"], 3)
            self.assertEqual(report["skipped_lines"], 0)

            self.assertEqual(
                [item["timestamp"][-2:]
                 for item in report["recent"]],
                ["03", "02", "01"]
            )

    def test_missing_log(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "missing.log"

            report = read_log(path, "ALERT")

            self.assertEqual(report["status"], "unavailable")


if __name__ == "__main__":
    unittest.main()
