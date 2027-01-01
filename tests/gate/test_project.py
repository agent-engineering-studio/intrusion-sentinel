"""This project's tables in the gate: which files of Intrusion Sentinel must get a specialist review.

The expected files come from CLAUDE.md and .claude/review-context.md, not from what the patterns match.
"""
import importlib.util
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def load_gate():
    spec = importlib.util.spec_from_file_location("gate_of_this_project", REPO / ".claude/hooks/gate.py")
    module = importlib.util.module_from_spec(spec)
    write, sys.dont_write_bytecode = sys.dont_write_bytecode, True  # leave no cache beside the hook
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = write
    return module


gate = load_gate()

CORE = "src/IntrusionSentinel.Core/"
SERVER = "src/IntrusionSentinel.Server/"

# Who signs in, with which role, and the files that receive what other machines send.
SIGN_IN_AND_ROLES = [
    SERVER + "Page/PageSignIn.cs",
    SERVER + "Page/PageAccountsFile.cs",
    SERVER + "Page/MachineRoles.cs",
    CORE + "Page/PageAccounts.cs",
    CORE + "Page/Apr1.cs",
    CORE + "Page/SignInThrottle.cs",
    SERVER + "Program.cs",
    SERVER + "Collector/IngestApi.cs",
]

# The gate itself, and what runs its checks.
THE_GATE = [
    "scripts/check",
    "Makefile",
    "tests/gate/test_gate.py",
    ".claude/hooks/gate.py",
    ".claude/settings.json",
]

# Key roles, sign-in, who approves, text from logs shown to a person, the gate itself.
SAFETY = SIGN_IN_AND_ROLES + THE_GATE + [
    CORE + "Cloud/HostProposal.cs",
    SERVER + "wwwroot/index.html",
    CORE + "Perimeter/TeamsMessage.cs",
    "deploy/linux/install.sh",
    "lab/isolation-check.sh",
    SERVER + "Tools/IntrusionTools.cs",
    SERVER + "RestApi.cs",
]

# What decides that something is an attack, and how loud it is said.
DETECTION = [
    CORE + "Cloud/CloudPolicy.cs",
    CORE + "Cloud/CloudGaps.cs",
    CORE + "Cloud/CloudReport.cs",
    CORE + "Cloud/CloudWatches.cs",
    CORE + "Cloud/CloudRules.cs",
    CORE + "Cloud/CloudQueries.cs",
    CORE + "Cloud/CloudAlerts.cs",
    CORE + "Cloud/CloudState.cs",
    SERVER + "Cloud/CloudWatch.cs",
    SERVER + "Alerts/AlertService.cs",
    CORE + "Guard/PostureChecks.cs",
    CORE + "Guard/GuardQueries.cs",
]

# No specialist: the tables are not simply "everything".
ORDINARY = [
    CORE + "Geo/GeoLocation.cs",
    SERVER + "SiteBrand.cs",
]


class ProjectTables(unittest.TestCase):
    def assert_exists(self, path):
        self.assertTrue((REPO / path).exists(), "%s is not in the repository: renamed?" % path)

    def test_every_domain_reviewer_has_an_agent_file(self):
        self.assertTrue(gate.DOMAIN_REVIEWERS)
        for name in gate.DOMAIN_REVIEWERS:
            with self.subTest(reviewer=name):
                self.assert_exists(".claude/agents/%s.md" % name)

    def assert_reviewed_by(self, reviewer, paths):
        for path in paths:
            with self.subTest(path=path):
                self.assert_exists(path)
                self.assertTrue(gate.DOMAIN_REVIEWERS[reviewer].search(path),
                                "%s does not get %s" % (path, reviewer))

    def test_roles_approvals_log_text_and_the_gate_need_the_safety_reviewer(self):
        self.assert_reviewed_by("safety-reviewer", SAFETY)

    def test_what_decides_an_attack_and_its_loudness_needs_the_detection_reviewer(self):
        self.assert_reviewed_by("detection-reviewer", DETECTION)

    def test_sign_in_roles_and_the_gate_are_sensitive(self):
        for path in SIGN_IN_AND_ROLES + THE_GATE:
            with self.subTest(path=path):
                self.assert_exists(path)
                self.assertTrue(gate.SENSITIVE.search(path), "%s is not SENSITIVE" % path)

    def test_ordinary_files_need_no_specialist(self):
        for path in ORDINARY:
            with self.subTest(path=path):
                self.assert_exists(path)
                self.assertIsNone(gate.SENSITIVE.search(path), "%s is SENSITIVE" % path)
                for name, pattern in gate.DOMAIN_REVIEWERS.items():
                    self.assertIsNone(pattern.search(path), "%s gets %s" % (path, name))


if __name__ == "__main__":
    unittest.main()
