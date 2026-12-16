import tempfile
import unittest
from pathlib import Path

from analyzer import (
    build_triage_payload,
    detect_brute_force,
    detect_post_burst_success,
    parse_logs,
    render_markdown_report,
)


class TestLogAnalyzer(unittest.TestCase):
    def test_parse_valid_and_malformed_lines(self) -> None:
        sample = "\n".join(
            [
                "2026-12-16T08:01:10Z user=jdoe ip=10.0.0.15 status=SUCCESS service=ssh",
                "broken log line without fields",
                "2026-12-16T08:02:00Z user=admin ip=203.0.113.45 status=FAILED service=ssh",
            ]
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = Path(tmpdir) / "test.log"
            log_file.write_text(sample, encoding="utf-8")

            events, malformed = parse_logs(log_file)
            self.assertEqual(len(events), 2)
            self.assertEqual(len(malformed), 1)
            self.assertEqual(events[0]["user"], "jdoe")

    def test_brute_force_sliding_window(self) -> None:
        sample = "\n".join(
            [
                "2026-12-16T08:05:01Z user=admin ip=203.0.113.45 status=FAILED service=ssh",
                "2026-12-16T08:05:15Z user=admin ip=203.0.113.45 status=FAILED service=ssh",
                "2026-12-16T08:05:30Z user=admin ip=203.0.113.45 status=FAILED service=ssh",
                "2026-12-16T08:12:30Z user=svc_app ip=198.51.100.12 status=FAILED service=ssh",
            ]
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = Path(tmpdir) / "burst.log"
            log_file.write_text(sample, encoding="utf-8")

            events, _ = parse_logs(log_file)
            alerts = detect_brute_force(events, threshold=3, window_seconds=120)

            self.assertEqual(len(alerts), 1)
            self.assertEqual(alerts[0]["ip"], "203.0.113.45")
            self.assertEqual(alerts[0]["failed_attempts_in_window"], 3)

    def test_compromise_correlation_and_markdown_rendering(self) -> None:
        sample = "\n".join(
            [
                "2026-12-16T08:05:01Z user=admin ip=203.0.113.45 status=FAILED service=ssh",
                "2026-12-16T08:05:14Z user=admin ip=203.0.113.45 status=FAILED service=ssh",
                "2026-12-16T08:05:29Z user=admin ip=203.0.113.45 status=FAILED service=ssh",
                "2026-12-16T08:06:02Z user=admin ip=203.0.113.45 status=SUCCESS service=ssh",
            ]
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = Path(tmpdir) / "compromise.log"
            log_file.write_text(sample, encoding="utf-8")

            events, malformed = parse_logs(log_file)
            alerts = detect_brute_force(events, threshold=3, window_seconds=120)
            compromises = detect_post_burst_success(events, alerts, followup_window_seconds=300)

            self.assertEqual(len(compromises), 1)
            self.assertEqual(compromises[0]["user"], "admin")

            payload = build_triage_payload(
                log_file,
                len(events),
                malformed,
                alerts,
                compromises,
                bad_ips={"203.0.113.45"},
                allow_ips=set(),
            )
            md = render_markdown_report(payload)
            self.assertIn("**HIGH**", md)
            self.assertIn("CRITICAL LEAD", md)


if __name__ == "__main__":
    unittest.main()