"""Tests for scripts/check. The tools it calls are fakes on PATH: nothing real runs."""
import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PROJECT = '[project]\nname = "x"\nversion = "0.1.0"\ndependencies = ["requests==2.31.0"]\n'
POETRY = ('[tool.poetry]\nname = "x"\nversion = "0.1.0"\n\n'
          '[tool.poetry.dependencies]\nrequests = "2.31.0"\n')
UV_TEST = "uv run python -m pytest -q"
UV_AUDIT = "uv run --isolated --frozen --all-packages --all-extras --all-groups pip-audit"


# A shell word made of quoted pieces, over as many lines as it takes: '...', "...", \' and so on.
QUOTED = r"""(?:'[^']*'|"(?:[^"\\]|\\.)*"|\\.)+"""
# The settings a project may change in scripts/check: how to find each one, and what the template has there.
DEFAULTS = (
    ("AUDIT", r".*", "${AUDIT:-1}"),
    ("AUDIT_DETECT", r".*", "${AUDIT_DETECT:-1}"),
    ("COMMANDS", QUOTED, "'\n'"),
    ("AUDIT_COMMANDS", QUOTED, "'\n'"),
)


def reset_settings(script):
    """The text of scripts/check with the settings a project may change put back to the template defaults."""
    for name, value, default in DEFAULTS:
        assignment = "%s=%s" % (name, default)
        script, count = re.subn(r"(?m)^%s=%s" % (name, value), lambda _: assignment, script)
        if not count:
            raise AssertionError("scripts/check has no %s= setting that these tests can reset" % name)
    return script


class ResetSettingsTest(unittest.TestCase):
    """The other tests start from the template defaults, whatever the project wrote in its scripts/check."""

    def configure(self, script, name, assignment):
        """`script`, at its defaults, with the line or block of `name` replaced as a project would."""
        default = next("%s=%s" % (n, d) for n, _, d in DEFAULTS if n == name)
        changed, count = re.subn("(?m)^" + re.escape(default), lambda _: assignment, script)
        self.assertEqual(count, 1, name)
        return changed

    def test_a_configured_script_is_reset_to_the_template_defaults(self):
        template = reset_settings((REPO / "scripts/check").read_text())
        for name, assignment in (
                ("COMMANDS", "COMMANDS='\nmake lint\n'"),
                ("COMMANDS", "COMMANDS='\n# the tests\nmake lint\npytest -k '\\''not slow'\\''\n'"),
                ("COMMANDS", "COMMANDS='make lint'"),
                ("AUDIT_COMMANDS", "AUDIT_COMMANDS='\npoetry audit\n'"),
                ("AUDIT_DETECT", "AUDIT_DETECT=${AUDIT_DETECT:-0}"),
                ("AUDIT", "AUDIT=${AUDIT:-0}")):
            with self.subTest(assignment=assignment):
                self.assertEqual(reset_settings(self.configure(template, name, assignment)), template)

    def test_all_settings_configured_together_are_reset(self):
        template = reset_settings((REPO / "scripts/check").read_text())
        configured = template
        for name, assignment in (
                ("COMMANDS", "COMMANDS='\nmake lint\n'"),
                ("AUDIT_COMMANDS", "AUDIT_COMMANDS='\npoetry audit\n'"),
                ("AUDIT_DETECT", "AUDIT_DETECT=${AUDIT_DETECT:-0}"),
                ("AUDIT", "AUDIT=${AUDIT:-0}")):
            configured = self.configure(configured, name, assignment)
        self.assertEqual(reset_settings(configured), template)

    def test_a_setting_that_is_not_found_is_reported_by_name(self):
        template = reset_settings((REPO / "scripts/check").read_text())
        for name, _, _ in DEFAULTS:
            with self.subTest(setting=name):
                renamed = re.sub("(?m)^%s=" % name, "OTHER_%s=" % name, template)
                with self.assertRaisesRegex(AssertionError, "no %s= setting" % name):
                    reset_settings(renamed)


class AuditTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.root = self.dir / "repo"
        (self.root / "scripts").mkdir(parents=True)
        self.fresh_script()
        self.bin = self.dir / "bin"
        self.bin.mkdir()
        self.log = self.dir / "calls.log"
        self.fake("go")

    def fresh_script(self):
        """A new copy of scripts/check, with the project's settings back to the template defaults."""
        (self.root / "scripts/check").write_text(reset_settings((REPO / "scripts/check").read_text()))
        (self.root / "scripts/check").chmod(0o755)

    def fake(self, name, code=0):
        p = self.bin / name
        p.write_text('#!/bin/sh\necho "%s $*" >> "%s"\nexit %d\n' % (name, self.log, code))
        p.chmod(0o755)

    def go_project(self):
        (self.root / "go.mod").write_text("module example.com/x\n")

    def calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def dotnet_project(self, list_output, list_code=0):
        """A fake `dotnet`: `test` passes, `list` prints and exits as told, and logs the CLI language it was given."""
        (self.root / "a.csproj").write_text("<Project/>\n")
        p = self.bin / "dotnet"
        p.write_text('#!/bin/sh\necho "dotnet $*" >> "%s"\n'
                     'if [ "$1" = list ]; then\n  echo "${DOTNET_CLI_UI_LANGUAGE:-unset}" >> "%s"\n'
                     '  echo "%s"\n  exit %d\nfi\nexit 0\n' % (self.log, self.dir / "language.log", list_output, list_code))
        p.chmod(0o755)

    def python_project(self, *extra):
        for name in ("pyproject.toml", *extra):
            (self.root / name).write_text("\n")

    def set_commands(self, variable, *lines):
        """Fill the empty `variable='...'` block of the copy of scripts/check."""
        script = self.root / "scripts/check"
        block = "%s='\n%s\n'" % (variable, "\n".join(lines))
        changed, count = re.subn(r"(?m)^%s='\n'" % variable, lambda _: block, script.read_text())
        self.assertEqual(count, 1, "scripts/check has no empty %s block" % variable)
        script.write_text(changed)

    def skipped(self, out):
        return [line for line in out.splitlines() if line.startswith("SKIPPED:")]

    def check(self, extra_path=(), **env):
        clean = {k: v for k, v in os.environ.items() if k not in ("AUDIT", "AUDIT_DETECT", "DOTNET_CLI_UI_LANGUAGE")}
        path = os.pathsep.join([str(self.bin), "/usr/bin", "/bin", *extra_path])
        r = subprocess.run([str(self.root / "scripts/check")], cwd=self.root, capture_output=True, text=True,
                           env=dict(clean, PATH=path, **env), timeout=60)
        return r.returncode, r.stdout + r.stderr

    def test_audit_runs_after_the_normal_commands(self):
        self.go_project()
        self.fake("govulncheck")
        code, out = self.check()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.calls(), ["go vet ./...", "go test ./...", "govulncheck ./..."])

    def test_failing_audit_fails_the_check(self):
        self.go_project()
        self.fake("govulncheck", 1)
        code, out = self.check()
        self.assertNotEqual(code, 0, out)
        self.assertNotEqual(code, 3, out)
        self.assertIn("FAILED: govulncheck ./...", out)

    def test_missing_audit_tool_is_declared_not_failed(self):
        self.go_project()
        code, out = self.check()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.calls(), ["go vet ./...", "go test ./..."])
        skipped = [line for line in out.splitlines() if line.startswith("SKIPPED:")]
        self.assertTrue(any("govulncheck" in line for line in skipped), out)

    def test_audit_can_be_switched_off(self):
        self.go_project()
        self.fake("govulncheck", 1)
        self.check()
        self.assertIn("govulncheck ./...", self.calls(), "control: without AUDIT=0 the audit runs")
        self.log.unlink()
        code, out = self.check(AUDIT="0")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.calls(), ["go vet ./...", "go test ./..."])

    def test_dotnet_project_with_one_kind_of_file_is_detected_and_audited(self):
        (self.root / "a.csproj").write_text("<Project/>\n")  # no .sln beside it
        p = self.bin / "dotnet"
        p.write_text('#!/bin/sh\necho "dotnet $*" >> "%s"\n'
                     '[ "$1" = list ] && echo "Project a has the following vulnerable packages"\nexit 0\n' % self.log)
        p.chmod(0o755)
        code, out = self.check()
        self.assertEqual(self.calls(), ["dotnet test --nologo", "dotnet list package --vulnerable --include-transitive"])
        self.assertEqual(code, 1, out)
        self.assertIn("ok: dotnet test --nologo", out)

    def test_dotnet_audit_asks_for_english_output(self):
        self.dotnet_project("no vulnerable packages")
        code, out = self.check()
        self.assertIn("dotnet list package --vulnerable --include-transitive", self.calls(), out)
        self.assertEqual((self.dir / "language.log").read_text().splitlines(), ["en"], out)

    def test_dotnet_list_that_fails_fails_the_check(self):
        self.dotnet_project("no vulnerable packages")
        code, out = self.check()
        self.assertEqual(code, 0, "control: a list that succeeds and reports nothing passes\n" + out)
        self.dotnet_project("error: restore failed", 1)
        code, out = self.check()
        self.assertNotEqual(code, 0, out)
        self.assertNotEqual(code, 3, out)
        self.assertTrue(any(line.startswith("FAILED:") and "dotnet list" in line for line in out.splitlines()), out)

    def test_pyproject_audit_covers_the_project_not_the_environment(self):
        self.python_project()
        (self.root / "pyproject.toml").write_text(PROJECT)
        self.fake("python")
        self.fake("pip-audit")
        code, out = self.check()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.calls(), ["python -m pytest -q", "pip-audit ."])
        self.log.unlink()
        (self.root / "requirements.txt").write_text("\n")
        code, out = self.check()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.calls(), ["python -m pytest -q", "pip-audit -r requirements.txt"])

    def assert_pyproject_audit_is_skipped(self, pyproject, commands):
        (self.root / "pyproject.toml").write_text(pyproject)
        for name in ("python", "ruff", "pip-audit"):
            self.fake(name)
        code, out = self.check()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.calls(), commands, out)
        skipped = [line for line in out.splitlines() if line.startswith("SKIPPED:")]
        self.assertTrue(any("pip-audit" in line for line in skipped), out)

    def test_pyproject_with_only_ruff_settings_is_not_audited(self):
        self.assert_pyproject_audit_is_skipped(
            "[tool.ruff]\nline-length = 100\n", ["ruff check .", "ruff format --check .", "python -m pytest -q"])

    def test_pyproject_with_only_poetry_tables_is_not_audited(self):
        self.assert_pyproject_audit_is_skipped(POETRY, ["python -m pytest -q"])

    def test_pyproject_with_dynamic_dependencies_is_not_audited(self):
        self.assert_pyproject_audit_is_skipped(
            '[project]\nname = "x"\nversion = "0.1.0"\ndynamic = ["dependencies"]\n', ["python -m pytest -q"])

    def test_dependencies_of_setuptools_dynamic_are_not_the_project_table(self):
        self.assert_pyproject_audit_is_skipped(
            '[project]\nname = "x"\nversion = "0.1.0"\ndynamic = ["dependencies"]\n\n'
            '[tool.setuptools.dynamic]\ndependencies = {file = ["requirements.in"]}\n', ["python -m pytest -q"])

    def test_dependencies_of_a_hatch_environment_are_not_the_project_table(self):
        self.assert_pyproject_audit_is_skipped(
            '[project]\nname = "x"\nversion = "0.1.0"\n\n'
            '[tool.hatch.envs.default]\ndependencies = ["pytest"]\n', ["python -m pytest -q"])

    def test_multiline_project_dependencies_followed_by_a_table_are_audited(self):
        (self.root / "pyproject.toml").write_text(
            '[project]\nname = "x"\nversion = "0.1.0"\ndependencies = [\n    "requests==2.31.0",\n]\n\n'
            '[tool.other]\nkey = 1\n')
        self.fake("python")
        self.fake("pip-audit")
        code, out = self.check()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.calls(), ["python -m pytest -q", "pip-audit ."], out)

    def uv_project(self, *packages):
        """A uv project whose lock file holds these packages."""
        (self.root / "pyproject.toml").write_text(PROJECT)
        (self.root / "uv.lock").write_text(
            "version = 1\n" + "".join('\n[[package]]\nname = "%s"\nversion = "1.0.0"\n' % p for p in packages))

    def test_uv_project_is_audited_with_its_locked_pip_audit(self):
        self.uv_project("requests", "pip-audit")
        self.fake("uv")  # no pip-audit on PATH: uv runs the locked one
        code, out = self.check()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.calls(), [UV_TEST, UV_AUDIT], out)
        self.assertNotIn("--exact", " ".join(self.calls()))

    def test_uv_project_without_a_locked_pip_audit_is_declared_skipped(self):
        self.uv_project("requests")
        self.fake("uv")
        self.fake("pip-audit")
        code, out = self.check()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.calls(), ["uv run python -m pytest -q"], out)
        skipped = [line for line in out.splitlines() if line.startswith("SKIPPED:")]
        self.assertTrue(any("pip-audit" in line for line in skipped), out)

    def test_uv_audit_is_skipped_when_uv_is_missing_even_with_pip_audit(self):
        self.uv_project("requests", "pip-audit")
        self.fake("pip-audit")
        code, out = self.check()  # the tests themselves fail here: they need uv too
        skipped = [line for line in out.splitlines() if line.startswith("SKIPPED:")]
        self.assertTrue(any(re.search(r"\buv\b", line) for line in skipped), out)
        self.assertEqual(self.calls(), [], out)

    @unittest.skipUnless(shutil.which("node"), "scripts/check needs node to read package.json")
    def test_yarn_audit_is_declared_skipped(self):
        (self.root / "package.json").write_text('{"scripts": {"test": "x"}}\n')
        (self.root / "yarn.lock").write_text("\n")
        self.fake("yarn")
        node = shutil.which("node", path=os.pathsep.join(["/usr/bin", "/bin"]))
        code, out = self.check(extra_path=() if node else (os.path.dirname(shutil.which("node")),))
        self.assertEqual(code, 0, out)
        self.assertEqual(self.calls(), ["yarn run test"], out)
        skipped = [line for line in out.splitlines() if line.startswith("SKIPPED:")]
        self.assert_names_both_audit_variables([line for line in skipped if "yarn" in line], out)
        self.assertNotIn("to COMMANDS", out)

    def assert_names_both_audit_variables(self, lines, out):
        self.assertTrue(any("AUDIT_COMMANDS" in line and "AUDIT_DETECT" in line for line in lines), out)

    # --- the text of COMMANDS and AUDIT_COMMANDS never changes what is detected
    def assert_yarn_audit_is_declared_skipped(self, commands, audit_commands, calls):
        (self.root / "yarn.lock").write_text("\n")
        self.fake("yarn")
        self.set_commands("COMMANDS", *commands)
        if audit_commands:
            self.set_commands("AUDIT_COMMANDS", *audit_commands)
        code, out = self.check()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.calls(), calls, out)
        self.assertTrue(any("yarn audit" in line for line in self.skipped(out)), out)

    def test_yarn_audit_in_commands_is_run_and_still_declared_skipped(self):
        self.assert_yarn_audit_is_declared_skipped(
            ["yarn run test", "yarn npm audit"], [], ["yarn run test", "yarn npm audit"])

    def test_yarn_audit_in_audit_commands_is_run_and_still_declared_skipped(self):
        self.assert_yarn_audit_is_declared_skipped(
            ["yarn run test"], ["yarn npm audit"], ["yarn run test", "yarn npm audit"])

    def poetry_project(self):
        (self.root / "pyproject.toml").write_text(POETRY)
        for name in ("python", "poetry", "pip-audit"):
            self.fake(name)

    def test_pip_audit_in_commands_is_run_and_still_declared_skipped(self):
        self.poetry_project()
        self.set_commands("COMMANDS", "python -m pytest -q", "pip-audit -r exported.txt")
        code, out = self.check()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.calls(), ["python -m pytest -q", "pip-audit -r exported.txt"], out)
        self.assertTrue(any("pip-audit" in line for line in self.skipped(out)), out)

    def test_pyproject_skipped_message_names_both_audit_variables(self):
        self.poetry_project()
        code, out = self.check()
        self.assertEqual(code, 0, out)
        self.assert_names_both_audit_variables([line for line in self.skipped(out) if "pip-audit" in line], out)
        self.assertNotIn("to COMMANDS", out)

    # --- AUDIT_COMMANDS
    def test_audit_commands_add_to_the_detected_checks_and_skipped_lines(self):
        self.poetry_project()
        self.set_commands("AUDIT_COMMANDS", "# the audit of this project", "poetry audit")
        code, out = self.check()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.calls(), ["python -m pytest -q", "poetry audit"], out)
        self.assertTrue(any("pip-audit" in line for line in self.skipped(out)), out)

    def test_audit_commands_run_after_the_detected_audits(self):
        self.go_project()
        self.fake("govulncheck")
        self.fake("extra-audit")
        self.set_commands("AUDIT_COMMANDS", "extra-audit one", "# extra-audit no", "extra-audit two")
        code, out = self.check()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.calls(), ["go vet ./...", "go test ./...", "govulncheck ./...",
                                        "extra-audit one", "extra-audit two"], out)

    def test_failing_audit_command_fails_the_check(self):
        self.go_project()
        self.fake("govulncheck")
        self.fake("extra-audit", 1)
        self.set_commands("AUDIT_COMMANDS", "extra-audit")
        code, out = self.check()
        self.assertNotIn(code, (0, 3), out)
        self.assertIn("FAILED: extra-audit", out.splitlines())

    def test_audit_commands_can_be_switched_off(self):
        self.go_project()
        self.fake("extra-audit", 1)
        self.set_commands("AUDIT_COMMANDS", "extra-audit")
        self.check()
        self.assertIn("extra-audit ", self.calls(), "control: without AUDIT=0 the command runs")
        self.log.unlink()
        code, out = self.check(AUDIT="0")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.calls(), ["go vet ./...", "go test ./..."])

    def test_audit_commands_alone_are_not_a_check(self):
        self.fake("poetry")
        self.set_commands("AUDIT_COMMANDS", "poetry audit")
        code, out = self.check()
        self.assertEqual(code, 3, out)
        self.assertEqual(self.calls(), [])

    def check_a_uv_project(self, variable, line):
        """A fresh copy of scripts/check with `line` in `variable`, on a uv project that locks pip-audit."""
        self.fresh_script()
        self.log.unlink(missing_ok=True)
        self.uv_project("requests", "pip-audit")
        for name in ("uv", "python", "pip", "npm", "pip-audit", "safety", "poetry", "pdm", "pipenv", "hatch"):
            self.fake(name)
        self.set_commands(variable, line)
        code, out = self.check()
        self.assertEqual(code, 0, out)
        return out

    def test_the_text_of_commands_does_not_turn_off_the_uv_audit(self):
        for line, call in (
                ("uv run pytest tests/test_audit.py", "uv run pytest tests/test_audit.py"),
                ("python -m pytest tests/safety", "python -m pytest tests/safety"),
                ("pip install pip-audit", "pip install pip-audit"),
                ("uv run pytest -q  # later: add pip-audit", "uv run pytest -q")):
            with self.subTest(line=line):
                out = self.check_a_uv_project("COMMANDS", line)
                self.assertEqual(self.calls(), [call, UV_AUDIT], out)

    def test_audit_commands_never_replace_the_detected_uv_audit(self):
        for line in ("pip-audit -r exported.txt", "python -m pip_audit", "safety check", "poetry audit", "pdm audit",
                     "pipenv run audit", "hatch run audit", "uv audit", "npm audit"):
            with self.subTest(line=line):
                out = self.check_a_uv_project("AUDIT_COMMANDS", line)
                self.assertEqual(self.calls(), [UV_TEST, UV_AUDIT, line], out)

    def conflicting_uv_project(self):
        """A uv project that locks pip-audit and declares conflicting extras, as uv writes them in uv.lock."""
        self.uv_project("requests", "pip-audit")
        lock = self.root / "uv.lock"
        lock.write_text(lock.read_text().replace(
            "version = 1\n", 'version = 1\nconflicts = [[\n    { package = "x", extra = "cpu" },\n'
                             '    { package = "x", extra = "gpu" },\n]]\n', 1))
        self.fake("uv")

    def test_uv_project_with_conflicts_is_declared_skipped_not_audited(self):
        self.conflicting_uv_project()
        code, out = self.check()
        self.assertEqual(code, 0, out)
        self.assertEqual(self.calls(), [UV_TEST], out)
        lines = [line for line in self.skipped(out) if "conflict" in line.lower()]
        self.assert_names_both_audit_variables(lines, out)

    # --- AUDIT_DETECT=0: no detected audit, only AUDIT_COMMANDS
    def assert_only_audit_commands_run(self, audit_command, calls):
        self.set_commands("AUDIT_COMMANDS", audit_command)
        code, out = self.check(AUDIT_DETECT="0")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.calls(), calls, out)
        self.assertEqual(self.skipped(out), [], out)

    def test_audit_detect_off_drops_the_yarn_skipped_line(self):
        (self.root / "yarn.lock").write_text("\n")
        self.fake("yarn")
        self.set_commands("COMMANDS", "yarn run test")
        self.assert_only_audit_commands_run("yarn npm audit", ["yarn run test", "yarn npm audit"])

    def test_audit_detect_off_drops_the_pyproject_skipped_line_and_keeps_the_tests(self):
        self.poetry_project()
        self.assert_only_audit_commands_run("poetry audit", ["python -m pytest -q", "poetry audit"])

    def test_audit_detect_off_drops_the_detected_uv_audit(self):
        self.uv_project("requests", "pip-audit")
        self.fake("uv")
        self.fake("pip-audit")
        self.assert_only_audit_commands_run("pip-audit -r exported.txt", [UV_TEST, "pip-audit -r exported.txt"])

    def test_audit_detect_off_drops_the_uv_conflicts_skipped_line(self):
        self.conflicting_uv_project()
        self.fake("extra-audit")
        self.assert_only_audit_commands_run("extra-audit", [UV_TEST, "extra-audit "])

    def test_audit_detect_off_drops_the_missing_tool_skipped_line(self):
        self.go_project()  # govulncheck is not installed
        self.fake("extra-audit")
        self.assert_only_audit_commands_run("extra-audit", ["go vet ./...", "go test ./...", "extra-audit "])

    def test_audit_detect_off_runs_audit_commands_after_the_checks_without_the_detected_audit(self):
        self.go_project()
        self.fake("govulncheck", 1)
        self.fake("extra-audit")
        self.assert_only_audit_commands_run("extra-audit", ["go vet ./...", "go test ./...", "extra-audit "])

    def test_audit_detect_off_without_audit_commands_says_nothing_audits(self):
        for name, lines in (("empty", []), ("comment only", ["# extra-audit"])):
            with self.subTest(audit_commands=name):
                self.fresh_script()
                self.log.unlink(missing_ok=True)
                self.go_project()
                self.fake("govulncheck", 1)
                if lines:
                    self.set_commands("AUDIT_COMMANDS", *lines)
                code, out = self.check(AUDIT_DETECT="0")
                self.assertEqual(code, 0, out)
                self.assertEqual(self.calls(), ["go vet ./...", "go test ./..."], out)
                skipped = self.skipped(out)
                self.assertEqual(len(skipped), 1, out)
                self.assertIn("AUDIT_DETECT=0", skipped[0])
                self.assertIn("AUDIT_COMMANDS", skipped[0])

    def test_audit_detect_off_without_audit_commands_keeps_a_failing_exit_code(self):
        self.go_project()
        self.fake("go", 1)
        code, out = self.check(AUDIT_DETECT="0")
        self.assertEqual(code, 1, out)
        self.assertTrue(any("AUDIT_DETECT=0" in line for line in self.skipped(out)), out)

    def test_audit_off_wins_over_audit_detect(self):
        for detect in ("0", "1"):
            for lines in ([], ["extra-audit"]):
                with self.subTest(AUDIT_DETECT=detect, audit_commands=lines):
                    self.fresh_script()
                    self.log.unlink(missing_ok=True)
                    self.go_project()
                    (self.root / "yarn.lock").write_text("\n")  # would be a SKIPPED line
                    self.fake("govulncheck", 1)
                    self.fake("extra-audit", 1)
                    if lines:
                        self.set_commands("AUDIT_COMMANDS", *lines)
                    code, out = self.check(AUDIT="0", AUDIT_DETECT=detect)
                    self.assertEqual(code, 0, out)
                    self.assertEqual(self.calls(), ["go vet ./...", "go test ./..."], out)
                    self.assertEqual(self.skipped(out), [], out)

    def test_an_audit_alone_is_not_a_check(self):
        self.fake("govulncheck")
        code, out = self.check()
        self.assertEqual(code, 3, out)
        self.assertEqual(self.calls(), [])


def step_script(name):
    """The body of the `run: |` block of the workflow step called `name`, dedented."""
    lines = (REPO / ".github/workflows/check.yml").read_text().splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == "- name: " + name)
    run = next(i for i in range(start + 1, len(lines)) if lines[i].strip() == "run: |")
    indent = len(lines[run]) - len(lines[run].lstrip())
    body = []
    for line in lines[run + 1:]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        body.append(line)
    return textwrap.dedent("\n".join(body) + "\n")


@unittest.skipUnless((REPO / ".github/workflows/check.yml").is_file(), "this project has another CI workflow")
class CiProjectChecksTest(unittest.TestCase):
    """The "Project checks" step, run as GitHub runs it by default (`bash -e`), around a fake scripts/check."""

    def step(self, code, output="ran"):
        root = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, root, True)
        (root / "scripts").mkdir()
        (root / "tmp").mkdir()
        (root / "scripts/check").write_text("#!/bin/sh\necho '%s'\nexit %d\n" % (output, code))
        (root / "scripts/check").chmod(0o755)
        (root / "step.sh").write_text(step_script("Project checks"))
        r = subprocess.run(["bash", "-e", str(root / "step.sh")], cwd=root, capture_output=True, text=True,
                           env=dict(os.environ, RUNNER_TEMP=str(root / "tmp")), timeout=60)
        return r.returncode, r.stdout + r.stderr

    def test_failing_check_fails_the_step(self):
        code, out = self.step(1)
        self.assertEqual(code, 1, out)

    def test_passing_check_passes_the_step(self):
        code, out = self.step(0)
        self.assertEqual(code, 0, out)

    def test_nothing_to_run_is_a_warning_not_a_failure(self):
        code, out = self.step(3)
        self.assertEqual(code, 0, out)
        self.assertIn("::warning::", out)
        self.assertIn("nothing to run", out)

    def test_skipped_line_becomes_a_warning(self):
        code, out = self.step(0, "SKIPPED: x")
        self.assertEqual(code, 0, out)
        self.assertIn("::warning::SKIPPED: x", out)


if __name__ == "__main__":
    unittest.main()
