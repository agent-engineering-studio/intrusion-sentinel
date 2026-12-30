import json
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import arming  # noqa: E402
import checks  # noqa: E402
import sender  # noqa: E402
from test_sender import Wire  # noqa: E402

CODE = "0123456789abcdef0123456789abcdef"
KEY = "test-only-key-000000000000000000"
SERVER = "https://sentinel.example/intrusion-mcp"
HOST = "staging.app.example"
NOW = 1798621200.0  # 2026-12-30 09:00:00Z


class Server:
    """Stands in for the watching server: answers the check of a permit and the watch's report from what the test sets."""

    def __init__(self):
        self.permit = {"holds": True, "operator": "anna@example.org", "host": HOST, "production": False, "watch": "",
                       "expiresAt": "2026-12-30T09:30:00Z", "seenFrom": "203.0.113.7"}
        self.report = {"name": "", "rulesOff": [], "signals": [],
                       "sources": [{"id": "app-insights", "status": "ok", "lastData": "2026-12-30T10:00:00Z"},
                                   {"id": "waf", "status": "ok", "lastData": "2026-12-30T10:00:00Z"}]}
        self.calls = []

    def ask(self, method, url, key, body=None):
        self.calls.append((method, url, key, body))
        if url.endswith("/trial-permits/check"):
            return (200, self.permit) if self.permit is not None else (None, None)
        return 200, self.report


class Desks(unittest.TestCase):
    def setUp(self):
        self.server, self.wire, self.kept, self.audit = Server(), Wire(answers=((403, [], b""),)), [], []
        self.now = NOW

    def desk(self, allowed=(HOST,), server=SERVER, key=KEY):
        def make(host, port, scheme, limits, number):
            self.made = (host, port, scheme, limits)
            return sender.Sender(host, port, scheme, limits, number, self.wire.transport, self.wire.clock, self.wire.sleep)

        return arming.Desk(allowed, checks.load(), server=server, key=key, ask=self.server.ask, clock=lambda: self.now,
                           sleep=lambda s: None, keep=self.kept.append, audit=lambda e, **f: self.audit.append((e, f)), sender=make)

    def run_one(self, desk, scenario="trial-sql-address"):
        state = desk.state()
        number, error = desk.start(scenario, lambda *a: None, target=state["host"] if state["armed"] else arming.LAB,
                                   code=CODE if state["armed"] else None)
        self.assertIsNone(error)
        for _ in range(500):
            # A trial with an expected signal is written twice: when its sending ends, and when it is judged.
            if self.kept and (not self.kept[-1]["expected"] or self.kept[-1]["expected"][0]["judgedAt"]):
                return self.kept[-1]
            time.sleep(0.01)
        self.fail("the trial did not end")

    def test_no_permit_no_trial_outside_the_lab(self):
        refusals = []
        refusals.append(self.desk(server=None).arm(CODE))
        refusals.append(self.desk(server="http://sentinel.example").arm(CODE))
        refusals.append(self.desk(key="").arm(CODE))
        refusals.append(self.desk().arm("short"))
        refusals.append(self.desk().arm(CODE + "; drop"))
        refusals.append(self.desk(allowed=("other.example",)).arm(CODE))
        self.server.permit = None
        refusals.append(self.desk().arm(CODE))
        self.server.permit = {"holds": False, "reason": "not-administrator"}
        refusals.append(self.desk().arm(CODE))
        self.server.permit = {**Server().permit, "expiresAt": "2026-12-30T08:59:00Z"}
        refusals.append(self.desk().arm(CODE))
        for state, error in refusals:
            self.assertIsNone(state)
            self.assertTrue(error)
        self.assertEqual([], self.wire.calls)

    def test_an_armed_desk_names_the_operator_and_never_the_key_or_the_code(self):
        desk = self.desk()
        state, error = desk.arm(CODE)
        self.assertIsNone(error)
        self.assertEqual(("anna@example.org", HOST, False), (state["operator"], state["host"], state["production"]))
        text = json.dumps([state, self.audit])
        self.assertNotIn(CODE, text)
        self.assertNotIn(KEY, text)
        self.assertEqual(SERVER + "/api/trial-permits/check", self.server.calls[0][1])

    def test_the_permit_is_asked_again_before_every_trial_and_the_trial_goes_to_its_host_only(self):
        desk = self.desk()
        desk.arm(CODE)
        self.server.report["signals"] = [{"rule": "request-sql-injection", "subject": "203.0.113.7", "count": 6,
                                          "first": "2026-12-30T09:00:00Z", "last": "2026-12-30T09:00:10Z", "details": {}}]
        line = self.run_one(desk)
        self.assertEqual(2, sum(1 for c in self.server.calls if c[1].endswith("/check")))
        self.assertEqual("2026-12-30T09:30:00Z", line["permitExpiresAt"])
        self.assertEqual((HOST, 443, "https", sender.STAGING), self.made)
        self.assertTrue(self.wire.calls and all(c[0] == HOST and c[3][sender.MARK_HEADER] == line["trial"] for c in self.wire.calls))
        self.assertEqual(("anna@example.org", HOST, False, "203.0.113.7"), (line["operator"], line["host"], line["production"], line["from"]))
        self.assertEqual([("request-sql-injection", "stopped and seen", None)], [(e["rule"], e["outcome"], e["reason"]) for e in line["expected"]])
        self.assertNotIn(CODE, json.dumps(line))

    def test_what_passed_and_was_not_seen_is_said(self):
        self.wire = Wire(answers=((200, [], b""),))
        desk = self.desk()
        desk.arm(CODE)
        line = self.run_one(desk)
        self.assertEqual("passed, not seen", line["expected"][0]["outcome"])
        self.assertEqual(6, len(line["passed"]))

    def test_a_permit_that_stopped_holding_starts_nothing_and_disarms(self):
        for after in ({"holds": False, "reason": "revoked"}, None, {**Server().permit, "host": "app.example"}):
            self.server.permit = Server().permit
            desk = self.desk(allowed=(HOST, "app.example"))
            desk.arm(CODE)
            self.server.permit = after
            number, error = desk.start("trial-sql-address", lambda *a: None, target=HOST, code=CODE)
            self.assertIsNone(number)
            self.assertTrue(error)
            self.assertFalse(desk.state()["armed"])
        self.assertEqual([], self.wire.calls)

    def test_who_reaches_the_console_without_the_code_starts_nothing_outside_the_lab(self):
        desk = self.desk()
        desk.arm(CODE)
        asked = len(self.server.calls)
        for target, code in ((HOST, None), (HOST, ""), (HOST, "0" * 32), (HOST, CODE[:-1]), (arming.LAB, None), (arming.LAB, CODE),
                             ("", CODE), ("other.example", CODE), (HOST, 7)):
            number, error = desk.start("trial-sql-address", lambda *a: None, target=target, code=code)
            self.assertIsNone(number, (target, code))
        self.assertTrue(desk.state()["armed"])
        self.assertEqual(asked, len(self.server.calls))
        self.assertEqual([], self.wire.calls)
        self.assertEqual([], self.kept)
        self.assertTrue(all(f.get("host") == HOST for e, f in self.audit if e == "trial-refused"))
        # And with no permit armed, nothing is sent to a host by naming it.
        self.assertIsNone(self.desk().start("trial-sql-address", lambda *a: None, target=HOST, code=CODE)[0])
        self.assertEqual([], self.wire.calls)

    def test_a_trial_is_written_when_its_sending_ends_and_again_when_it_is_judged(self):
        desk = self.desk()
        desk.arm(CODE)
        last = self.run_one(desk)
        self.assertEqual(2, len(self.kept))
        self.assertEqual(self.kept[0]["trial"], last["trial"])
        self.assertEqual(("not judged", "logs-late", None), tuple(self.kept[0]["expected"][0][k] for k in ("outcome", "reason", "judgedAt")))
        events = [e for e, _ in self.audit]
        self.assertLess(events.index("trial-ended"), events.index("trial-judged"))

    def test_a_watch_that_answers_something_else_gives_no_verdict_and_loses_no_record(self):
        desk = self.desk()
        desk.arm(CODE)
        for odd in ({"sources": "text", "signals": 3, "rulesOff": None}, {"signals": [{"rule": "request-sql-injection", "details": "text"}]}, []):
            self.kept.clear()
            self.server.report = odd
            self.assertEqual("not judged", self.run_one(desk)["expected"][0]["outcome"])

    def test_an_address_the_server_did_not_see_is_not_compared(self):
        for seen in ("127.0.0.1", "10.0.0.4", "192.168.1.9", "", "text"):
            self.kept.clear()
            self.server.permit = {**Server().permit, "seenFrom": seen}
            desk = self.desk()
            desk.arm(CODE)
            judged = self.run_one(desk)["expected"][0]
            self.assertEqual(("not judged", "address-unknown"), (judged["outcome"], judged["reason"]))

    def test_production_has_its_own_limits_and_its_own_checks(self):
        self.server.permit = {**Server().permit, "host": "app.example", "production": True, "watch": "prod"}
        self.server.report["name"] = "prod"
        desk = self.desk(allowed=("app.example",))
        desk.arm(CODE)
        line = self.run_one(desk)
        self.assertEqual(("app.example", 443, "https", sender.PRODUCTION), self.made)
        self.assertTrue(line["production"])

    def test_the_report_of_another_watch_is_not_read(self):
        self.server.permit = {**Server().permit, "watch": "prod"}
        self.server.report["name"] = "another"
        desk = self.desk()
        desk.arm(CODE)
        judged = self.run_one(desk)["expected"][0]
        self.assertEqual(("not judged", "source-missing"), (judged["outcome"], judged["reason"]))

    def test_an_address_banned_by_the_trial_before_is_not_a_result(self):
        desk = self.desk()
        desk.arm(CODE)
        first = self.run_one(desk)
        self.kept.clear()
        second = self.run_one(desk)
        self.assertEqual("stopped, not seen", first["expected"][0]["outcome"])
        self.assertEqual(("not judged", "address-banned"), (second["expected"][0]["outcome"], second["expected"][0]["reason"]))

    def test_with_no_permit_a_trial_goes_to_lab_01(self):
        desk = self.desk()
        line = self.run_one(desk)
        self.assertEqual(("203.0.113.250", 80, "http", sender.STAGING), self.made)
        self.assertEqual((None, [], False), (line["operator"], line["expected"], line["production"]))
        self.assertEqual([], [c for c in self.server.calls if c[1].endswith("/check")])

    def test_one_trial_at_a_time_and_a_person_stops_it(self):
        gate = threading.Event()

        def slow(scheme, host, port, method, path, headers, body, timeout):
            gate.wait(5)
            return 200, [], b""

        self.wire.transport = slow
        desk = self.desk()
        number, error = desk.start("trial-refused", lambda *a: None)
        self.assertIsNone(error)
        self.assertEqual((None, "a trial is already running: one at a time"), desk.start("trial-sql-address", lambda *a: None))
        self.assertTrue(desk.stop())
        gate.set()
        for _ in range(500):
            if self.kept:
                break
            time.sleep(0.01)
        self.assertEqual("person", self.kept[-1]["endedBy"])
        self.assertLess(self.kept[-1]["sent"], 30)
        self.assertEqual((None, "unknown scenario"), desk.start("port-scan", lambda *a: None))

    def test_a_running_trial_ends_with_the_permit(self):
        class Running:
            reason = None

            def stop(self, reason):
                self.reason = reason

        desk = self.desk()
        permit, _ = desk._check(CODE)
        running, done = Running(), threading.Event()
        self.now = permit["expires"]
        desk._guard(running, permit, CODE, done)
        self.assertEqual("permit", running.reason)

        # The server stops saying yes while the trial runs: asked again after a minute, and the trial ends.
        running, self.now = Running(), NOW
        self.server.permit = {"holds": False, "reason": "revoked"}
        threading.Timer(0.2, lambda: setattr(self, "now", NOW + arming.CHECK_EVERY)).start()
        desk._guard(running, {**permit, "expires": NOW + 3600}, CODE, done)
        self.assertEqual("permit", running.reason)

        # A guard that fails ends the trial: it never runs unwatched.
        running = Running()
        desk._guard(running, {"expires": "not a time"}, CODE, done)
        self.assertEqual("permit", running.reason)

    def test_the_address_of_the_watching_server_is_https_and_plain(self):
        self.assertEqual("https://s.example/intrusion-mcp/api", arming.api_base("https://s.example/intrusion-mcp/mcp"))
        self.assertEqual("https://s.example/api", arming.api_base("https://s.example/api/"))
        for bad in ("http://s.example", "s.example", "", None, "https://user:pw@s.example", "https://s.example/?x=1", "file:///etc/passwd"):
            self.assertIsNone(arming.api_base(bad))


if __name__ == "__main__":
    unittest.main()
