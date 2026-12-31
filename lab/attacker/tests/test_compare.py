import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import compare  # noqa: E402

START, END = 1798621200.0, 1798621260.0  # 2026-12-30 09:00:00Z and a minute later
FROM = "203.0.113.7"
RULE = "request-sql-injection"


def a_report(signals=(), last_data="2026-12-30T09:05:00Z", status="ok", rules_off=(), source="app-insights"):
    return {"rulesOff": list(rules_off), "sources": [{"id": source, "status": status, "lastData": last_data}], "signals": list(signals)}


def a_signal(rule=RULE, subject=FROM, first="2026-12-30T09:00:05Z", last="2026-12-30T09:00:40Z", count=6, details=None):
    return {"rule": rule, "subject": subject, "first": first, "last": last, "count": count, "details": details or {}}


def facts(**changed):
    return {"sent": 6, "answered": 0, "applicable": True, "endedBy": "finished", "banned": False, **changed}


def judge(report, the_facts=None, waited=False, rule=RULE):
    return compare.judge(rule, the_facts or facts(), report, START, END, FROM, waited)


class Outcomes(unittest.TestCase):
    def test_the_table_of_the_data_model(self):
        self.assertEqual(("stopped and seen", None), judge(a_report([a_signal()])))
        self.assertEqual(("passed and seen", None), judge(a_report([a_signal()]), facts(answered=2)))
        self.assertEqual(("stopped, not seen", None), judge(a_report()))
        self.assertEqual(("passed, not seen", None), judge(a_report(), facts(answered=1)))

    def test_logs_that_have_not_arrived_are_waited_for_and_then_not_judged(self):
        late = a_report(last_data="2026-12-30T08:59:00Z")
        self.assertIsNone(judge(late))
        self.assertEqual(("not judged", "logs-late"), judge(late, waited=True))
        self.assertIsNone(judge(a_report(last_data=None)))

    def test_a_source_that_is_missing_or_a_rule_that_is_off_is_not_a_miss(self):
        for report in (None, {}, a_report(status="missing"), a_report(rules_off=[RULE]), a_report(source="waf"), "text"):
            self.assertEqual(("not judged", "source-missing"), judge(report))

    def test_a_trial_that_proves_nothing_is_not_judged(self):
        seen = a_report([a_signal()])
        self.assertEqual(("not judged", "not-applicable"), judge(seen, facts(applicable=False)))
        self.assertEqual(("not judged", "address-banned"), judge(seen, facts(banned=True)))
        self.assertEqual(("not judged", "stopped-early"), judge(seen, facts(sent=2, endedBy="errors")))
        self.assertEqual(("stopped and seen", None), judge(seen, facts(sent=3, endedBy="person")))

    def test_a_signal_of_another_rule_time_or_address_is_not_ours(self):
        for other in (a_signal(rule="waf-sql-injection"), a_signal(subject="198.51.100.9"),
                      a_signal(first="2026-12-30T07:00:00Z", last="2026-12-30T07:10:00Z"),
                      a_signal(first="2026-12-30T10:00:00Z", last="2026-12-30T10:10:00Z"),
                      a_signal(first="never", last=None), "text"):
            self.assertEqual(("stopped, not seen", None), judge(a_report([other])))

    def test_our_address_may_be_in_a_detail_among_others(self):
        signal = a_signal(subject="app.example", details={"ips": "198.51.100.9, 203.0.113.7"})
        self.assertEqual(("stopped and seen", None), judge(a_report([signal])))
        self.assertEqual(("stopped, not seen", None), judge(a_report([a_signal(subject="app.example", details={"ips": "203.0.113.77"})])))

    def test_where_the_address_is_hidden_a_place_is_ours_only_when_it_counts_no_more_than_we_sent(self):
        place = a_signal(subject="Bari, Italy", count=6)
        self.assertEqual(("stopped and seen", None), judge(a_report([place])))
        self.assertEqual(("not judged", "place-hidden"), judge(a_report([a_signal(subject="Bari, Italy", count=40)])))

    def test_each_rule_reads_its_own_source(self):
        self.assertEqual(("stopped, not seen", None), judge(a_report(source="waf"), rule="waf-sql-injection"))
        self.assertEqual(("not judged", "source-missing"), judge(a_report(), rule="waf-sql-injection"))


if __name__ == "__main__":
    unittest.main()
