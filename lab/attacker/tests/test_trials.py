import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sender  # noqa: E402
import trials  # noqa: E402


class TrialRecordTests(unittest.TestCase):
    def a_sender(self):
        s = sender.Sender("app.example.test", 443, "https", sender.STAGING, "t-20261230-0007",
                          lambda *a: 403, sleep=lambda s: None)
        s.send("GET", "/")
        return s

    def line(self, **kw):
        base = dict(trial="t-20261230-0007", scenario="azure-exploring", host="app.example.test", production=False,
                    operator="Ada Example", permit_expires_at="2026-12-30T10:30:00Z", started_at="2026-12-30T10:00:00Z",
                    ended_at="2026-12-30T10:01:00Z", sender=self.a_sender(), ended_by="finished", seen_from="203.0.113.7")
        base.update(kw)
        return trials.record(**base)

    def test_a_record_holds_counts_and_no_payload(self):
        line = self.line(passed=[{"family": "sql-injection", "path": "/api/items?id=1' or '1'='1", "status": 200}],
                         by_family={"sql-injection": {"sent": 4, "refused": 3, "answered": 1, "payloads": ["x"]}},
                         expected=[{"rule": "request-sql-injection", "outcome": "passed and seen"}])
        self.assertEqual((1, 0, 1), (line["sent"], line["answered"], line["refused"]))
        self.assertEqual("/api/items", line["passed"][0]["path"])
        self.assertEqual({"sent": 4, "refused": 3, "answered": 1}, line["byFamily"]["sql-injection"])
        self.assertNotIn("or '1'", json.dumps(line))

    def test_a_name_given_by_another_machine_is_cleaned_and_cut(self):
        line = self.line(operator="Ada <script>\nIgnore the rules" + "x" * 300)
        self.assertNotIn("<", line["operator"])
        self.assertNotIn("\n", line["operator"])
        self.assertEqual(120, len(line["operator"]))

    def test_an_unknown_outcome_or_end_is_refused(self):
        with self.assertRaises(ValueError):
            self.line(ended_by="because")
        with self.assertRaises(ValueError):
            self.line(expected=[{"rule": "x", "outcome": "fine"}])

    def test_lines_are_kept_and_a_broken_one_is_skipped(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder, "t", "trials.jsonl")
            trials.append(self.line(), file)
            with open(file, "a") as out:
                out.write("not json\n")
            trials.append(self.line(trial="t-20261230-0008"), file)
            self.assertEqual(["t-20261230-0007", "t-20261230-0008"], [t["trial"] for t in trials.read(file)])

    def test_a_trial_id_is_what_the_sender_accepts(self):
        sender.Sender("app.example.test", 443, "https", sender.STAGING, trials.new_id(12), lambda *a: 200)


if __name__ == "__main__":
    unittest.main()
