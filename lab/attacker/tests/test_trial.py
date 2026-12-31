import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sender  # noqa: E402
import trial  # noqa: E402
from test_sender import TRIAL, Wire  # noqa: E402


def a_sender(wire, limits=sender.STAGING):
    return sender.Sender("app.example", 443, "https", limits, TRIAL, wire.transport, wire.clock, wire.sleep)


class TrialScenarios(unittest.TestCase):
    def test_a_tool_is_aimed_at_the_forwarder_and_never_told_the_application(self):
        for args in (trial.scanner_arguments(4321, ["http/a.yaml"], TRIAL, 2), trial.tester_arguments(4321, "/tmp/cases", TRIAL, 2)):
            text = " ".join(args)
            self.assertIn(f"http://{trial.forwarder.ADDRESS}:4321", text)
            self.assertIn(f"{sender.MARK_HEADER}: {TRIAL}", text)
            self.assertNotIn("app.example", text)

    def test_the_scanner_does_not_update_call_out_or_keep_answers(self):
        args = trial.scanner_arguments(1, ["http/a.yaml"], TRIAL, 2)
        for option in ("-ni", "-duc", "-or", "-dr", "-no-stdin"):
            self.assertIn(option, args)
        self.assertEqual("2", args[args.index("-rl") + 1])

    def test_the_tester_sends_no_report_and_one_request_at_a_time(self):
        args = trial.tester_arguments(1, "/tmp/cases", TRIAL, 2)
        self.assertEqual("1", args[args.index("--workers") + 1])
        self.assertEqual("500", args[args.index("--sendDelay") + 1])
        self.assertEqual("none", args[args.index("--reportFormat") + 1])
        self.assertIn("--noEmailReport", args)

    def test_a_share_of_the_trial_is_not_passed(self):
        wire = Wire()
        watched = trial.Watched(a_sender(wire), most=2)
        watched.send("GET", "/a")
        watched.send("GET", "/b")
        with self.assertRaises(sender.Stopped):
            watched.send("GET", "/c")
        self.assertEqual(2, len(wire.calls))
        self.assertTrue(watched.over)

    def test_a_path_the_application_does_not_have_is_not_counted_as_stopped(self):
        seen = [("/a", 403), ("/b", 404), ("/c", 200), ("/d", None), ("/e", 500)]
        self.assertEqual({"sent": 5, "refused": 1, "answered": 1, "notApplicable": 1}, trial.counts(seen, missing_is_a_result=False))
        self.assertEqual({"sent": 5, "refused": 1, "answered": 2, "notApplicable": 0}, trial.counts(seen))

    def test_the_hand_written_scenarios_stay_small_and_marked(self):
        for name, most in (("trial-refused", 30), ("trial-sql-address", 6), ("trial-sql-firewall", 8)):
            wire = Wire(answers=((403, [], b""),))
            snd = a_sender(wire, sender.PRODUCTION)
            result, ended = trial.run(name, snd, None, lambda *a: None)
            self.assertEqual("finished", ended)
            self.assertEqual(most, len(wire.calls))
            self.assertTrue(all(c[0] == "app.example" and c[3][sender.MARK_HEADER] == TRIAL for c in wire.calls))
            self.assertEqual([], result["passed"])

    def test_no_sql_form_waits_changes_or_runs(self):
        for form in trial.SQL_FORMS:
            for word in ("sleep", "waitfor", "benchmark", "drop", "exec", "shutdown", "xp_", "into", "delete", "update", "insert"):
                self.assertNotIn(word, form.lower())

    def test_a_persons_own_protected_paths_are_plain_paths(self):
        self.assertEqual(trial.PROTECTED_PATHS, trial.protected_paths(""))
        self.assertEqual(("/api/a", "/api/b"), trial.protected_paths("/api/a, /api/b"))
        for bad in ("api/a", "/a?x=1", "/a/../b", "/a b", "//" + "x" * 130, ",".join(["/a"] * 21)):
            with self.assertRaises(ValueError):
                trial.protected_paths(bad)


if __name__ == "__main__":
    unittest.main()
