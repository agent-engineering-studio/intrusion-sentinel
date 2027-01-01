"""This project's tables in the gate: which files of Intrusion Sentinel must get a specialist review.

The expected files come from CLAUDE.md and .claude/review-context.md, not from what the patterns match.
"""
import importlib.util
import subprocess
import sys
import tempfile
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

# For the structural test only: every other file of src/ that the gate counts must get a reviewer. A file goes here
# only if it clearly decides nothing about security, approvals, detection, parsing of outside text, what leaves the
# machine, keys or tenants, or what runs as root. In doubt it does not: give it a reviewer in the gate's tables.
ORDINARY_FILES = ORDINARY + [
    # A sorted in-memory list of address ranges with a binary search: it reads no file and judges no value.
    CORE + "Geo/CompactRanges.cs",
    # Gives documentation addresses (RFC 5737), which no real host sees, the invented places of the demo.
    CORE + "Geo/DocumentationAwareGeo.cs",
    # The developer's local launch profile for the simulated mode: not part of an installation.
    SERVER + "Properties/launchSettings.json",
]
ORDINARY_FOLDERS = (
    # The invented host, guardians and places of the demo: no real log, host or person is read or judged here.
    CORE + "Simulation/",
)

# What the Azure-only and cloud modes are set up with: where data is read from, and what is watched.
AZURE_SETUP = [
    SERVER + "Cloud/AzureEnvFile.cs",
    SERVER + "Cloud/AzureSetupCommand.cs",
    SERVER + "Cloud/AzureOptions.cs",
]

# Which tenant and host a key may read or write, and what may go outside.
TENANTS_AND_BOUNDARIES = [
    SERVER + "Sources/QueryScope.cs",
    SERVER + "Sources/SourceResolver.cs",
    SERVER + "Collector/CollectorOptions.cs",
    CORE + "Collector/StorePaths.cs",
    CORE + "Collector/IngestRequest.cs",
    CORE + "Perimeter/OutsidePolicy.cs",
    SERVER + "Perimeter/PerimeterOptions.cs",
]

# Reading of outside text and records that a verdict is built on.
PARSING_AND_VERDICTS = [
    CORE + "Sources/LogLines.cs",
    CORE + "Investigation/Investigation.cs",
    CORE + "Investigation/OutsideAnswers.cs",
    CORE + "Audit/AuditParsers.cs",
    CORE + "Guard/GuardianRecords.cs",
    CORE + "Cloud/CloudPlaces.cs",
]

# Code that reads as root or with a credential, or sends data to another service.
PRIVILEGED_OR_OUTBOUND = [
    SERVER + "Audit/AuditCollector.cs",
    SERVER + "Sources/ToolkitRecordFiles.cs",
    SERVER + "Cloud/LogAnalyticsClient.cs",
    SERVER + "Investigation/InvestigationService.cs",
    SERVER + "Agent/AgentWorker.cs",
]

# Commands that change what is blocked or let through.
BLOCKING_COMMANDS = [
    SERVER + "Crowdsec/CrowdsecCommand.cs",
    SERVER + "Egress/EgressCommand.cs",
]


# Sends an alert out of the machine, and says where to and from which level.
ALERT_DELIVERY = [
    SERVER + "Alerts/TeamsAlertSender.cs",
    SERVER + "Alerts/AlertOptions.cs",
]


def tracked(*pathspecs, repo=REPO):
    """The files git knows of, and the new ones not yet staged; never the ignored ones."""
    out = subprocess.run(["git", "-C", str(repo), "ls-files", "-z", "--cached", "--others", "--exclude-standard",
                          "--", *pathspecs], capture_output=True, text=True, check=True).stdout
    return [name for name in out.split("\0") if name]


# What the unsandboxed scripts/check builds from: a change here can run code, or fetch it from elsewhere.
BUILD_INPUTS = ["nuget.config", "Directory.Build.props", "Directory.Packages.props", "global.json"]

# Folders whose files the agents run or follow.
AGENT_FOLDERS = [".specify/scripts", ".specify/templates", ".specify/workflows", ".specify/integrations"]

# Not in the repository yet: whoever adds one must not slip past the gate.
FUTURE_AGENT_FILES = [
    ".specify/extensions.yml", ".claude/commands/x.md", ".claude/output-styles/x.md",
    # Spec Kit presets and extensions: templates the agents follow, scripts they run, and what registers them.
    ".specify/presets/p/templates/plan-template.md",
    ".specify/extensions/x/templates/y.md",
    ".specify/extensions/x/scripts/bash/run.sh",
    ".specify/extensions/x/extension.yml",
    ".specify/extensions/.registry",
    # The other spellings and files that the patterns of the gate already name.
    ".specify/extensions.yaml",
    ".specify/hooks.yml",
    ".claude/loop.md",
    ".claude/workflows/x.md",
]

# Inputs of the unsandboxed scripts/check that a project may add: MSBuild, NuGet tools, other package managers, git.
FUTURE_BUILD_INPUTS = [
    "Directory.Build.targets",
    "Directory.Build.rsp",
    "Directory.Solution.props",
    "Directory.Solution.targets",
    "build/custom.targets",
    "src/x/extra.props",
    "IntrusionSentinel.slnx",
    ".config/dotnet-tools.json",
    "package.json",
    "pyproject.toml",
    ".gitattributes",
    # Other files that scripts/check keys on, and what decides where npm fetches from.
    "go.mod",
    "Cargo.toml",
    "uv.lock",
    "requirements.txt",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    ".npmrc",
]

# An ignore file decides what git, and so the gate, sees: one line in it hides a new file from the review.
IGNORE_FILES = [".gitignore", "src/x/.gitignore"]

# The macOS filesystem does not tell upper case from lower: these are read as the files the agents follow or run.
OTHER_CASE_AGENT_FILES = [
    ".specify/Presets/p/templates/plan-template.md",
    ".specify/EXTENSIONS/x/templates/y.md",
    ".Claude/skills/z/SKILL.md",
]
OTHER_CASE_GATED = OTHER_CASE_AGENT_FILES + ["src/claude.md", ".SPECIFY/scripts/bash/run.sh"]

# Already reviewed like code, and must stay so.
AGENT_DOCUMENTS = [
    "CLAUDE.md",
    ".specify/memory/constitution.md",
    "RESPONSIBLE_USE.md",
    "docs/ai-agents.md",
    ".claude/review-context.md",
    ".claude/agents/safety-reviewer.md",
    ".claude/skills/quality-gate/SKILL.md",
    # What git ignores under .specify/: a line there hides a new preset from the gate.
    ".specify/.gitignore",
]

# Records of work, which instruct nobody.
UNGATED = [
    "specs/016-quieter-azure-watch/spec.md",
    ".specify/bugs/x/assessment.md",
    ".claude/state/x",
    # Local state of Spec Kit, which git ignores, and another checkout of the project, gated where it is worked on.
    ".specify/feature.json",
    ".claude/worktrees/x/CLAUDE.md",
    # The gate's state under another case is the same folder on macOS.
    ".claude/State/x",
    # Records of work in YAML: only the files directly under .specify/ add commands to Spec Kit.
    ".specify/bugs/x/d.yml",
    ".specify/memory/n.yaml",
    # Licences and notes, which the exclusions name as they are spelled.
    "LICENSE",
    "src/IntrusionSentinel.Server/wwwroot/vendor/leaflet/LICENSE",
    "README.md",
]

# Only near an excluded name: ignoring case must widen what is gated, never what is excluded.
NOT_EXCLUDED_BY_ANOTHER_CASE = [
    "src/x/LicenseCheck.cs",
    "src/License.props",
    "deploy/linux/license-install.sh",
    ".github/workflows/license.yml",
    "tests/LicenseTests.cs",
    "Specs/a.cs",
    "docs/Notes.MD",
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
        for path in ORDINARY_FILES:
            with self.subTest(path=path):
                self.assert_exists(path)
                self.assertIsNone(gate.SENSITIVE.search(path), "%s is SENSITIVE" % path)
                for name, pattern in gate.DOMAIN_REVIEWERS.items():
                    self.assertIsNone(pattern.search(path), "%s gets %s" % (path, name))

    def test_every_source_file_has_a_reviewer_or_is_listed_as_ordinary(self):
        unclassified = [
            path for path in tracked("src")
            if gate.gated(path)
            and not gate.SENSITIVE.search(path)
            and not any(pattern.search(path) for pattern in gate.DOMAIN_REVIEWERS.values())
            and path not in ORDINARY_FILES
            and not path.startswith(ORDINARY_FOLDERS)
        ]
        if unclassified:
            self.fail("%d file(s) of src/ get no specialist and are not listed as ordinary:\n%s"
                      % (len(unclassified), "\n".join(unclassified)))

    def test_the_ordinary_list_names_only_what_is_there(self):
        for path in ORDINARY_FILES + list(ORDINARY_FOLDERS):
            with self.subTest(path=path):
                self.assertTrue(tracked(path), "%s is not tracked: renamed?" % path)

    def test_the_file_list_sees_a_new_file_before_it_is_staged(self):
        with tempfile.TemporaryDirectory() as repo:
            subprocess.run(["git", "init", "-q", repo], check=True, capture_output=True)
            for rel, text in ((".gitignore", "src/ignored.cs\n"), ("src/new.cs", "x\n"), ("src/ignored.cs", "x\n")):
                path = Path(repo, rel)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            self.assertEqual(tracked("src", repo=repo), ["src/new.cs"])

    def assert_sensitive(self, paths):
        for path in paths:
            with self.subTest(path=path):
                self.assert_exists(path)
                self.assertTrue(gate.SENSITIVE.search(path), "%s is not SENSITIVE" % path)

    def test_azure_setup_needs_the_safety_reviewer(self):
        self.assert_reviewed_by("safety-reviewer", AZURE_SETUP)

    def test_azure_setup_needs_the_detection_reviewer(self):
        self.assert_reviewed_by("detection-reviewer", AZURE_SETUP)

    def test_tenants_and_boundaries_are_sensitive(self):
        self.assert_sensitive(TENANTS_AND_BOUNDARIES)

    def test_tenants_and_boundaries_need_the_safety_reviewer(self):
        self.assert_reviewed_by("safety-reviewer", TENANTS_AND_BOUNDARIES)

    def test_parsing_and_verdicts_need_the_detection_reviewer(self):
        self.assert_reviewed_by("detection-reviewer", PARSING_AND_VERDICTS)

    def test_privileged_or_outbound_code_is_sensitive(self):
        self.assert_sensitive(PRIVILEGED_OR_OUTBOUND)

    def test_alert_delivery_is_sensitive(self):
        self.assert_sensitive(ALERT_DELIVERY)

    def test_future_build_inputs_of_the_check_are_gated_and_sensitive(self):
        for path in FUTURE_BUILD_INPUTS:
            with self.subTest(path=path):
                self.assertTrue(gate.gated(path), "%s skips the gate" % path)
                self.assertTrue(gate.SENSITIVE.search(path), "%s is not SENSITIVE" % path)

    def test_blocking_commands_need_the_detection_reviewer(self):
        self.assert_reviewed_by("detection-reviewer", BLOCKING_COMMANDS)

    def test_blocking_commands_need_the_safety_reviewer(self):
        self.assert_reviewed_by("safety-reviewer", BLOCKING_COMMANDS)

    def test_build_inputs_of_the_check_are_gated_and_sensitive(self):
        projects = tracked("*.csproj")
        self.assertTrue(projects)
        for path in BUILD_INPUTS + projects:
            with self.subTest(path=path):
                self.assert_exists(path)
                self.assertTrue(gate.gated(path), "%s skips the gate" % path)
                self.assertTrue(gate.SENSITIVE.search(path), "%s is not SENSITIVE" % path)

    def assert_reviewed_as_instructions(self, path):
        self.assertTrue(gate.gated(path), "%s skips the gate" % path)
        self.assertTrue(gate.SENSITIVE.search(path), "%s is not SENSITIVE" % path)
        self.assertTrue(gate.DOMAIN_REVIEWERS["safety-reviewer"].search(path),
                        "%s does not get safety-reviewer" % path)

    def test_what_the_agents_run_or_follow_under_specify_is_reviewed(self):
        paths = [path for folder in AGENT_FOLDERS if (REPO / folder).is_dir() for path in tracked(folder)]
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(path=path):
                self.assert_reviewed_as_instructions(path)

    def test_new_extensions_commands_and_output_styles_are_reviewed(self):
        for path in FUTURE_AGENT_FILES:
            with self.subTest(path=path):
                self.assert_reviewed_as_instructions(path)

    def test_documents_that_instruct_the_agents_are_reviewed(self):
        for path in AGENT_DOCUMENTS:
            with self.subTest(path=path):
                self.assert_exists(path)
                self.assert_reviewed_as_instructions(path)

    def test_every_ignore_file_is_gated_and_sensitive(self):
        for path in IGNORE_FILES:
            with self.subTest(path=path):
                self.assertTrue(gate.gated(path), "%s skips the gate" % path)
                self.assertTrue(gate.SENSITIVE.search(path), "%s is not SENSITIVE" % path)

    def test_another_case_of_a_name_does_not_skip_the_gate(self):
        for path in OTHER_CASE_GATED:
            with self.subTest(path=path):
                self.assertTrue(gate.gated(path), "%s skips the gate" % path)

    def test_another_case_of_an_agent_file_is_reviewed_as_instructions(self):
        for path in OTHER_CASE_AGENT_FILES:
            with self.subTest(path=path):
                self.assert_reviewed_as_instructions(path)

    def test_another_case_of_an_excluded_name_does_not_skip_the_gate(self):
        for path in NOT_EXCLUDED_BY_ANOTHER_CASE:
            with self.subTest(path=path):
                self.assertTrue(gate.gated(path), "%s skips the gate" % path)

    def test_a_letter_that_only_the_disk_folds_does_not_skip_the_gate(self):
        # U+017F, the long s: macOS reads it as `s`, str.lower() leaves it as it is.
        path = ".specify/pre\u017fets/p/templates/plan-template.md"
        self.assertTrue(gate.gated(path), "%a skips the gate" % path)

    def test_specifications_bug_reports_and_gate_state_skip_the_gate(self):
        for path in UNGATED:
            with self.subTest(path=path):
                self.assertFalse(gate.gated(path), "%s is gated" % path)


if __name__ == "__main__":
    unittest.main()
