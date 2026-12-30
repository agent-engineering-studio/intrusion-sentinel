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
            text = (root / name).read_text()
            tags = next(line.split(":", 1)[1].split(",") for line in text.splitlines() if line.strip().startswith("tags:"))
            protocol = "http" if any(line.startswith("http:") for line in text.splitlines()) else "other"
            self.assertTrue(checks.template_allowed(tags, protocol), name)
        families = {p.stem for p in Path("/lab/gotestwaf/testcases/owasp").glob("*.yml")}
        self.assertEqual(set(sets["staging"]["tester"]["families"]), families)


if __name__ == "__main__":
    unittest.main()
