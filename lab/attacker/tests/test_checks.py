import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import checks  # noqa: E402
import sender  # noqa: E402


def a_set(**changes):
    data = {"version": 1, "limits": {"perSecond": 10, "perTrial": 2000},
            "scanner": {"tool": "nuclei", "toolVersion": "v3.0.0", "templatesCommit": "a" * 40,
                        "templates": ["http/exposures/configs/sample.yaml"]},
            "tester": {"tool": "gotestwaf", "toolVersion": "v0.5.0", "families": ["sql-injection"]}}
    data.update(changes)
    return json.dumps(data)


class CheckSetTests(unittest.TestCase):
    def test_the_sets_of_the_repository_are_valid(self):
        sets = checks.load()
        self.assertEqual(sender.STAGING, sets["staging"]["limits"])
        self.assertEqual(sender.PRODUCTION, sets["production"]["limits"])

    def test_limits_are_never_above_the_codes(self):
        parsed = checks.parse(a_set(limits={"perSecond": 500, "perTrial": 100000}), production=True)
        self.assertEqual(sender.PRODUCTION, parsed["limits"])

    def test_an_unknown_field_a_path_outside_or_another_tool_is_refused(self):
        for bad in (a_set(extra=1),
                    a_set(scanner={"tool": "nuclei", "toolVersion": "", "templatesCommit": "", "templates": ["../x.yaml"]}),
                    a_set(scanner={"tool": "nuclei", "toolVersion": "", "templatesCommit": "", "templates": ["network/x.yaml"]}),
                    a_set(scanner={"tool": "sqlmap", "toolVersion": "", "templatesCommit": "", "templates": []}),
                    a_set(tester={"tool": "gotestwaf", "toolVersion": "", "families": ["a b"]}),
                    a_set(limits={"perSecond": 0, "perTrial": 1}),
                    "not json"):
            with self.assertRaises(checks.CheckSetError):
                checks.parse(bad, production=False)

    def test_production_runs_nothing_that_staging_does_not(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "staging.json").write_text(a_set())
            Path(folder, "production.json").write_text(a_set(tester={"tool": "gotestwaf", "toolVersion": "", "families": ["xss-scripting"]}))
            with self.assertRaises(checks.CheckSetError):
                checks.load(folder)

    def test_a_template_that_loads_changes_or_guesses_is_not_allowed(self):
        self.assertTrue(checks.template_allowed(["exposure", "config"], "http"))
        for tag in ("dos", "fuzz", "intrusive", "brute-force", "takeover"):
            self.assertFalse(checks.template_allowed(["exposure", tag.upper()], "http"))
        self.assertFalse(checks.template_allowed(["exposure"], "tcp"))

    @unittest.skipUnless(Path("/lab/nuclei-templates").is_dir(), "only in the attacker's image, where the checks are")
    def test_the_image_holds_exactly_the_named_checks_and_each_is_allowed(self):
        sets = checks.load()
        named = set(sets["staging"]["scanner"]["templates"])
        root = Path("/lab/nuclei-templates")
        self.assertEqual(named, {str(p.relative_to(root)) for p in root.rglob("*.yaml")})
        for name in named:
            self.assertTrue(checks.template_text_allowed((root / name).read_text()), name)
        files = list(Path("/lab/gotestwaf/testcases/owasp").glob("*.yml"))
        self.assertEqual(set(sets["staging"]["tester"]["families"]), {p.stem for p in files})
        for file in files:
            text, stay = checks.trim_family(file.read_text())
            self.assertEqual(file.read_text(), text, file.name)
            self.assertGreater(stay, 0, file.name)

    def test_a_template_that_tries_a_list_writes_or_is_written_by_hand_is_not_allowed(self):
        plain = "id: x\ninfo:\n  tags: exposure,config\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/.git/config'\n"
        self.assertTrue(checks.template_text_allowed(plain))
        for bad in (plain.replace("GET", "POST"), plain.replace("GET", "DEBUG"), plain + "    payloads:\n      a: b\n",
                    plain.replace("  - method: GET", "  - raw:\n      - |\n        GET / HTTP/1.1"), plain.replace("http:", "tcp:"),
                    plain.replace("exposure,config", "exposure,intrusive"), plain + "self-contained: true\n"):
            self.assertFalse(checks.template_text_allowed(bad), bad)

    def test_a_payload_that_waits_changes_runs_or_names_another_machine_is_left_out(self):
        family = ('payload:\n  - "1 or 1=1"\n  - "(select(sleep(15)))"\n  - "; EXEC xp_cmdshell @c"\n  - "<!ENTITY x SYSTEM \\"http" "://a.example/\\">"\n'
                  '  - "1 union select null"\nencoder:\n  - URL\nplaceholder:\n  - URLParam\ntype: SQL\n')
        text, stay = checks.trim_family(family)
        self.assertEqual(2, stay)
        self.assertEqual('payload:\n  - "1 or 1=1"\n  - "1 union select null"\nencoder:\n  - URL\nplaceholder:\n  - URLParam\ntype: SQL\n', text)
        self.assertEqual(0, checks.trim_family('payload:\n  - "sleep(1)"\nencoder:\n  - URL\n')[1])


if __name__ == "__main__":
    unittest.main()
