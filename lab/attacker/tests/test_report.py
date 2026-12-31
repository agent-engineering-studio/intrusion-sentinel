import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import report  # noqa: E402

HOST = "staging.app.example"


def a_trial(number, scenario, outcome=None, rule="request-sql-injection", families=None, passed=(), host=HOST):
    return {"trial": f"t-20261230-{number:04d}", "scenario": scenario, "host": host, "production": False,
            "startedAt": f"2026-12-30T09:{number:02d}:00Z", "endedAt": f"2026-12-30T09:{number:02d}:30Z",
            "byFamily": families or {}, "passed": list(passed),
            "expected": [{"rule": rule, "outcome": outcome, "reason": None}] if outcome else []}


class Reports(unittest.TestCase):
    def test_what_passed_and_was_not_seen_comes_first(self):
        lines = [a_trial(1, "trial-sql-firewall", "stopped and seen", rule="waf-sql-injection"),
                 a_trial(2, "trial-refused", "not judged", rule="exploring-requests"),
                 a_trial(3, "trial-sql-address", "passed, not seen")]
        made = report.build(lines, HOST)
        self.assertEqual(["passed, not seen", "not judged", "stopped and seen"], [s["outcome"] for s in made["signals"]])
        self.assertEqual((3, "2026-12-30T09:01:00Z", "2026-12-30T09:03:30Z"), (made["trials"], made["from"], made["until"]))

    def test_the_families_that_passed_are_said_with_their_paths_and_no_payload(self):
        families = {"sql-injection": {"sent": 40, "refused": 38, "answered": 2}, "xss-scripting": {"sent": 30, "refused": 30, "answered": 0}}
        passed = [{"family": "sql-injection", "path": "/search", "status": 200}, {"family": "sql-injection", "path": "/search", "status": 200}]
        made = report.build([a_trial(1, "trial-tester", families=families, passed=passed)], HOST)
        self.assertEqual([{"scenario": "trial-tester", "trial": "t-20261230-0001", "family": "sql-injection", "passed": 2, "sent": 40, "paths": ["/search"]}],
                         made["passed"])

    def test_what_changed_since_the_trial_before_of_the_same_scenario(self):
        lines = [a_trial(1, "trial-sql-address", "passed, not seen"),
                 a_trial(2, "trial-tester", families={"sql-injection": {"sent": 40, "refused": 30, "answered": 10}}),
                 a_trial(3, "trial-sql-address", "stopped and seen"),
                 a_trial(4, "trial-tester", families={"sql-injection": {"sent": 40, "refused": 40, "answered": 0}}),
                 a_trial(5, "trial-sql-address", "passed, not seen", host="other.example")]
        made = report.build(lines, HOST)
        self.assertEqual([{"scenario": "trial-sql-address", "what": "request-sql-injection", "before": "passed, not seen", "now": "stopped and seen"},
                          {"scenario": "trial-tester", "what": "sql-injection", "before": "10 passed", "now": "0 passed"}], made["changes"])
        self.assertEqual([], made["passed"])
        self.assertEqual(4, made["trials"])

    def test_a_host_with_no_trial_has_no_report_and_hosts_are_the_latest_first(self):
        lines = [a_trial(1, "trial-tester"), a_trial(2, "trial-tester", host="other.example"), "text", {"host": 3}]
        self.assertIsNone(report.build(lines, "nobody.example"))
        self.assertEqual(["other.example", HOST], report.hosts(lines))


if __name__ == "__main__":
    unittest.main()
