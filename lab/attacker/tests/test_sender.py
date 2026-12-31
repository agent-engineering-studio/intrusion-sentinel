import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sender  # noqa: E402

TRIAL = "t-20261230-0001"


class Wire:
    """Stands in for the network: records what would leave, answers from a list."""

    def __init__(self, answers=(200,)):
        self.answers, self.calls, self.now, self.slept = list(answers), [], 0.0, []

    def transport(self, scheme, host, port, method, path, headers, body, timeout):
        self.calls.append((host, method, path, dict(headers)))
        answer = self.answers[min(len(self.calls) - 1, len(self.answers) - 1)]
        if answer is None:
            raise OSError("no answer")
        return answer

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


def make(wire, limits=sender.STAGING):
    return sender.Sender("app.example.test", 443, "https", limits, TRIAL, wire.transport, wire.clock, wire.sleep)


class SenderTests(unittest.TestCase):
    def test_every_request_carries_the_mark_and_cannot_replace_it(self):
        wire = Wire()
        make(wire).send("GET", "/", headers={"X-Intrusion-Sentinel-Trial": "x", "User-Agent": "y", "Host": "other.example.test"})
        headers = wire.calls[0][3]
        self.assertEqual(TRIAL, headers[sender.MARK_HEADER])
        self.assertEqual(sender.USER_AGENT, headers["User-Agent"])
        self.assertNotIn("Host", headers)

    def test_it_sends_to_its_own_host_only(self):
        wire = Wire()
        with self.assertRaises(ValueError):
            make(wire).send("GET", "/", host="other.example.test")
        self.assertEqual([], wire.calls)

    def test_requests_are_spaced_by_the_rate(self):
        wire = Wire()
        s = make(wire, sender.PRODUCTION)
        for _ in range(3):
            s.send("GET", "/")
        self.assertEqual([0.5, 0.5], wire.slept)

    def test_it_stops_at_the_limit_of_a_trial(self):
        wire = Wire()
        s = make(wire, sender.Limits(10, 3))
        for _ in range(3):
            s.send("GET", "/")
        with self.assertRaises(sender.Stopped) as stopped:
            s.send("GET", "/")
        self.assertEqual("limit", stopped.exception.reason)
        self.assertEqual(3, len(wire.calls))

    def test_a_person_stops_it_at_once(self):
        wire = Wire()
        s = make(wire)
        s.send("GET", "/")
        s.stop()
        with self.assertRaises(sender.Stopped) as stopped:
            s.send("GET", "/")
        self.assertEqual("person", stopped.exception.reason)
        self.assertEqual(1, len(wire.calls))

    def test_three_requests_with_no_answer_end_the_trial(self):
        wire = Wire([None])
        s = make(wire)
        for _ in range(3):
            self.assertIsNone(s.send("GET", "/"))
        with self.assertRaises(sender.Stopped) as stopped:
            s.send("GET", "/")
        self.assertEqual("errors", stopped.exception.reason)
        self.assertEqual(3, s.no_answer)

    def test_server_errors_in_more_than_half_of_the_last_twenty_end_it(self):
        wire = Wire([500, 200] * 4 + [500] * 12)
        s = make(wire)
        for _ in range(20):
            s.send("GET", "/")
        with self.assertRaises(sender.Stopped):
            s.send("GET", "/")

    def test_a_refusal_by_the_defence_is_a_result_not_a_failure(self):
        wire = Wire([403])
        s = make(wire)
        for _ in range(40):
            s.send("GET", "/")
        self.assertEqual((40, 0, None), (s.refused, s.errors, s.ended_by))

    def test_no_limit_above_the_codes_can_be_asked(self):
        self.assertEqual(sender.PRODUCTION, sender.limits_for(True, (50, 9000)))
        self.assertEqual(sender.Limits(1, 100), sender.limits_for(True, (1, 100)))
        with self.assertRaises(ValueError):
            sender.Sender("app.example.test", 443, "https", sender.Limits(11, 2000), TRIAL)
        with self.assertRaises(ValueError):
            sender.limits_for(False, (0, 10))

    def test_a_path_cannot_carry_a_second_request(self):
        with self.assertRaises(ValueError):
            make(Wire()).send("GET", "/a\r\nHost: other.example.test")


if __name__ == "__main__":
    unittest.main()
