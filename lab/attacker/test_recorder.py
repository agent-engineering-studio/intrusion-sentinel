"""Tests of the run record (python3 -m unittest discover -s lab/attacker -p 'test_*.py'). No network, no lab."""
import hashlib
import json
import os
import re
import tempfile
import unittest
from unittest import mock

import recorder
import scenarios

HERE = os.path.dirname(os.path.abspath(__file__))


class RecorderTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "runs.jsonl")
        patch = mock.patch.object(recorder, "PATH", self.path)
        patch.start()
        self.addCleanup(self.dir.cleanup)
        self.addCleanup(patch.stop)

    def lines(self):
        with open(self.path) as f:
            return [json.loads(line) for line in f]

    def run_scenario(self, scenario_id, fn, external=None):
        scenario = {**next(s for s in scenarios.SCENARIOS if s["id"] == scenario_id), "run": fn}
        run = {"log": [], "status": "in corso", "finished": None}
        scenarios.Runner()._run(scenario, run, external)
        return run

    def test_a_run_writes_a_start_and_an_end_with_exactly_the_agreed_fields(self):
        self.run_scenario("ssh-fast", lambda log: scenarios.observe("refused"))
        start, end = self.lines()
        self.assertEqual({"v", "event", "run", "step", "scenario", "at", "expectations", "tests"}, start.keys())
        self.assertEqual({"v", "event", "run", "step", "at", "result", "observed"}, end.keys())
        self.assertRegex(start["run"], r"^run-[0-9a-f]{12}$")
        self.assertEqual((start["run"], 1), (end["run"], end["step"]))
        self.assertRegex(start["at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        with open(os.path.join(HERE, "expectations.json"), "rb") as f:
            self.assertEqual(hashlib.sha256(f.read()).hexdigest(), start["expectations"])
        self.assertEqual([{"id": "ssh-brute-force", "sources": ["203.0.113.20"], "signal": "type:SshBruteForce", "launched": 10,
                           "blockExpected": True}], start["tests"])
        self.assertEqual(("finished", {"accepted": 0, "refused": 1, "noAnswer": 0}), (end["result"], end["observed"]))

    def test_the_full_night_is_one_run_with_a_step_for_each_scenario(self):
        steps = next(s for s in recorder.EXPECTATIONS["scenarios"] if s["scenario"] == "full-night")["steps"]
        names = {s["id"]: s["run"].__name__ for s in scenarios.SCENARIOS}
        with mock.patch.multiple(scenarios, **{names[s]: lambda log: None for s in steps}):
            self.run_scenario("full-night", scenarios.full_night)
        starts = [line for line in self.lines() if line["event"] == "start"]
        self.assertEqual(steps, [s["scenario"] for s in starts])
        self.assertEqual(list(range(1, len(steps) + 1)), [s["step"] for s in starts])
        self.assertEqual(1, len({s["run"] for s in starts}))

    def test_an_error_ends_the_step_as_failed(self):
        def broken(log):
            raise RuntimeError("secret text")
        run = self.run_scenario("web-scan", broken)
        self.assertEqual("errore", run["status"])
        self.assertEqual("failed", self.lines()[1]["result"])

    def test_an_attack_that_could_not_be_launched_is_failed(self):
        with mock.patch.object(scenarios, "_wg_conf", return_value=None):
            self.run_scenario("vpn-stolen", scenarios.vpn_stolen)
        self.assertEqual("failed", self.lines()[1]["result"])

    def test_a_run_against_an_external_server_leaves_no_record(self):
        # Nothing is contacted: the scenario does nothing, and the address is the lab's own.
        self.run_scenario("web-scan", lambda log: None, external={"host": "lab-01", "web": "x", "api": "https://203.0.113.250/api"})
        self.assertFalse(os.path.exists(self.path))

    def test_a_record_that_cannot_be_written_does_not_stop_the_scenario(self):
        with mock.patch.object(recorder, "PATH", os.path.join(self.dir.name, "missing", "runs.jsonl")):
            run = self.run_scenario("web-scan", lambda log: log("fatto"))
        self.assertEqual("finito", run["status"])
        self.assertTrue(any("registro" in e["msg"] for e in run["log"]))

    def test_half_a_line_left_by_a_full_disk_does_not_stop_the_next_scenarios(self):
        with open(self.path, "w") as f:
            f.write('{"v":1,"event":"sta{"v":1}\n[]\n{"run":[]}\n')
        run = self.run_scenario("ssh-fast", lambda log: None)
        self.assertNotIn("errore", run["status"])
        with open(self.path) as f:
            self.assertEqual(["start", "end"], [json.loads(line)["event"] for line in f.read().splitlines()[-2:]])

    def test_the_file_keeps_whole_runs_within_its_limits(self):
        with mock.patch.object(recorder, "MAX_RUNS", 5), mock.patch.object(recorder, "MAX_LINES", 6):
            for _ in range(9):
                self.run_scenario("port-scan", lambda log: None)
        lines = self.lines()
        self.assertEqual(6, len(lines))
        self.assertEqual(["start", "end"] * 3, [line["event"] for line in lines])

    def test_no_payload_account_or_password_reaches_the_record(self):
        def attack(log):
            with mock.patch.object(scenarios, "_connect", side_effect=OSError("refused")):
                scenarios.web_exploit(log)
        self.run_scenario("web-exploit", attack)
        with open(self.path) as f:
            text = f.read()
        for secret in ["passwd", "UNION", "jndi", scenarios.LAB_PASSWORD, "operatore", "http", "/index"]:
            self.assertNotIn(secret, text)
        self.assertEqual(6, self.lines()[1]["observed"]["noAnswer"])

    def test_the_flood_is_counted_although_other_threads_send_it(self):
        with mock.patch.object(scenarios, "http_get", return_value=429):
            self.run_scenario("flood", scenarios.flood)
        self.assertEqual(300, self.lines()[1]["observed"]["refused"])

    def test_every_scenario_has_an_expectation_and_the_sources_agree(self):
        expected = {s["scenario"]: s for s in recorder.EXPECTATIONS["scenarios"]}
        self.assertEqual({s["id"] for s in scenarios.SCENARIOS}, set(expected))
        for s in scenarios.SCENARIOS:
            shown = set() if s["id"] == "campaign" else set(re.findall(r"\d+\.\d+\.\d+\.\d+", s["source"]))
            have = {ip for t in expected[s["id"]]["tests"] for ip in t["sources"]} | set(expected[s["id"]].get("sources", []))
            self.assertLessEqual(shown, have, s["id"])


if __name__ == "__main__":
    unittest.main()
