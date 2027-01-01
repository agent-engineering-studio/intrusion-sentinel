"""Tests for the quality gate. They use throwaway git repositories and no model."""
import importlib.util
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]

# Fake secrets are assembled at runtime, so that no scanner finds one in this file.
ALNUM = "a1B2c3D4e5F6g7H8i9J0" * 3
CRED = "x9Kf2mQp" + "7Lw4Zt8Rb3Nc"
AWS = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
AWS_LINE = 'k = "%s"' % AWS
MARKER = "  # gate:allow-secret"
CRED_WITH_SYMBOLS = "x9Kf!2mQ" + "p7~Lw4.Z" + "t8Rb"
SKIPPED = "SKIPPED: govulncheck ./... (govulncheck is not installed): dependencies were not audited."


def assign(name, value, op=" = ", quote='"'):
    return name + op + quote + value + quote


def slack_webhook(token, team="T" + ALNUM[:8].upper(), channel="B" + ALNUM[:8].upper()):
    return "https://hooks." + "slack.com/services/%s/%s/%s" % (team, channel, token)


def pem(kind=""):
    return "-----BEGIN " + kind + "PRIVATE " + "KEY-----"


# (kind, line, the part that must never be printed); lengths are the minimum that must match
SECRETS = [
    ("AWS access key", AWS_LINE, AWS),
    ("private key", pem(), pem()),
    ("private key", pem("RSA "), pem("RSA ")),
    ("private key", pem("EC "), pem("EC ")),
    ("private key", pem("OPENSSH "), pem("OPENSSH ")),
    *[("GitHub token", 'k = "gh%s_%s"' % (c, ALNUM[:36]), ALNUM[:36]) for c in "pousr"],
    ("GitHub token", 'k = "github' + '_pat_%s_x"' % ALNUM[:20], ALNUM[:20]),
    *[("Slack token", 'k = "xox%s-%s"' % (c, "12345-abcd"), "12345-abcd") for c in "baprs"],
    ("Stripe live key", 'k = "sk_' + 'live_%s"' % ALNUM[:24], ALNUM[:24]),
    ("Stripe live key", 'k = "rk_' + 'live_%s"' % ALNUM[:24], ALNUM[:24]),
    ("Anthropic API key", 'k = "sk-' + 'ant-%s_-x"' % ALNUM[:17], ALNUM[:17]),
    ("Google API key", 'k = "AI' + 'za%s_-x"' % ALNUM[:32], ALNUM[:32]),
    ("Azure storage key", "Endpoint=x;Account" + "Key=%s+/==" % ALNUM[:36], ALNUM[:36]),
    *[("hard-coded credential", assign(n, CRED, op, q), CRED) for n, op, q in (
        ("db_" + "password", " = ", '"'), ("PASS" + "WD", "=", "'"), ("client_" + "secret", " = ", '"'),
        ("auth" + "Token", ": ", '"'), ("API_" + "KEY", " = ", '"'), ("api" + "key", ": ", "'"),
        ("api-" + "key", ": ", '"'))],
    ("hard-coded credential", '  "api_' + 'key": "%s",' % CRED, CRED),
    ("hard-coded credential", assign("pass" + "word", CRED[:16]), CRED[:16]),
]

NOT_SECRETS = [
    'password = os.environ["DB_PASSWORD"]',
    'token = "<your-token-goes-here>"',
    'api_key = "${API_KEY_FROM_ENV}"',
    'password = "changeme"',
    assign("pass" + "word", CRED[:15]),
    assign("greeting", CRED),
    'k = "%s"' % AWS[:-1],
    'k = "ghp_%s"' % ALNUM[:35],
    'k = "github' + '_pat_%s"' % ALNUM[:21],
    'k = "xoxb-%s"' % ALNUM[:9],
    'k = "sk_' + 'live_%s"' % ALNUM[:23],
    'k = "sk_' + 'test_%s"' % ALNUM[:24],
    'k = "sk-' + 'ant-%s"' % ALNUM[:19],
    'k = "AI' + 'za%s"' % ALNUM[:34],
    "Account" + "Key=%s" % ALNUM[:39],
    "-----BEGIN " + "PUBLIC KEY-----",
    slack_webhook(ALNUM[:23]),  # one character short
]

# The keyword is not the end of the identifier: the value is a name, not a credential.
NOT_CREDENTIAL_NAMES = [
    assign("token" + "izer", "bert-base-uncased-v2"),
    '"token' + 'izer": "sentence-transformers/all-MiniLM-L6-v2",',
    assign("secret" + "Name", "myapp-prod-tls-cert-2024", ": "),
    '"secret' + 'Name": "prod-db-credentials-2024",',
    assign("password" + "_hasher", "pbkdf2_sha256_600000"),
    assign("TOKEN" + "_ENDPOINT_AUTH", "client_secret_post_v2"),
    '"api_key' + '_env": "MY_SERVICE_API_KEY_V2"',
    '"token' + '_endpoint": "oauth2-token-endpoint-v1"',
]

# (syntax, line, value)
OTHER_CREDENTIALS = [
    ("Go", assign("tok" + "en", CRED, " := "), CRED),
    ("TypeScript", assign("const api" + "Key: string", CRED), CRED),
    ("Python annotation", assign("api_" + "key: str", CRED), CRED),
    ("PHP", "'pass" + "word' => '%s'" % CRED, CRED),
    ("backtick", assign("pass" + "word", CRED, quote="`"), CRED),
    ("value with symbols", assign("pass" + "word", CRED_WITH_SYMBOLS), CRED_WITH_SYMBOLS),
    ("secret_key", assign("secret" + "_key", CRED), CRED),
    ("access_key", assign("access" + "_key", CRED), CRED),
]


# A value that points to where the secret is (a URL, an ARN, a variable) is not the secret.
REFERENCES = [
    assign("tok" + "en", "https://login.example.com/oauth2/v2.0/token"),
    assign("sec" + "ret", "arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/db", ": "),
    assign("pass" + "word", "$DB_PASSWORD_PROD_V2", ": "),
    assign("api" + "Key", "process.env.API_KEY_V2", ": "),
    assign("pass" + "word", "os.environ.DB_PASSWORD_V2"),
    assign("SUBJECT_TOK" + "EN", "urn:ietf:params:oauth:token-type:access_token2"),
]


class GateTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.root = self.dir / "repo"
        (self.root / ".claude/hooks").mkdir(parents=True)
        (self.root / "scripts").mkdir()
        shutil.copy(REPO / ".claude/hooks/gate.py", self.root / ".claude/hooks/gate.py")
        self.set_in_gate("DOMAIN_REVIEWERS = {}")  # the project's own reviewers are not what is tested here
        self.write(".gitignore", ".claude/state/\n__pycache__/\n")
        self.check(0)
        self.write("src/app.py", "x = 1\n")
        self.sh("git", "init", "-q", "-b", "main")
        self.commit()

    def sh(self, *cmd):
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
        return subprocess.run(cmd, cwd=self.root, env=env, check=True, capture_output=True, text=True).stdout

    def commit(self):
        self.sh("git", "add", "-A")
        self.sh("git", "commit", "-qm", "c")

    def write(self, rel, text):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def set_in_gate(self, setting):
        """Override a setting of the throwaway copy of the gate. The last call wins."""
        gate = self.root / ".claude/hooks/gate.py"
        source = gate.read_text()
        # After whatever the project set, at the line that ends the settings: the tests hold for any project.
        end = "\n# " + "-" * 75 + "\n"
        self.assertEqual(source.count(end), 1)
        gate.write_text(source.replace(end, "\n%s%s" % (setting, end)))

    def check(self, code, output="check-output"):
        self.write("scripts/check", "#!/bin/sh\necho ran >> .claude/state/ran\necho '%s'\nexit %d\n" % (output, code))
        (self.root / "scripts/check").chmod(0o755)

    def runs(self):
        p = self.root / ".claude/state/ran"
        return len(p.read_text().splitlines()) if p.exists() else 0

    def gate(self, *args, data=None, cwd=None, **env):
        clean = {k: v for k, v in os.environ.items() if k != "CLAUDE_GATE"}
        r = subprocess.run([sys.executable, str(self.root / ".claude/hooks/gate.py"), *args],
                           input=json.dumps(data) if data is not None else None, capture_output=True, text=True,
                           cwd=cwd or self.root, env=dict(clean, CLAUDE_PROJECT_DIR=str(self.root), **env))
        self.assertNotIn("Traceback", r.stderr)
        return r

    def start(self, sid="s"):
        self.gate("session-start", data={"session_id": sid, "cwd": str(self.root)})

    def stop(self, sid="s", cwd=None, env=None, **extra):
        out = self.gate("stop", data={"session_id": sid, "cwd": str(cwd or self.root), **extra}, **(env or {})).stdout
        return json.loads(out) if out.strip() else {}

    def plan(self):
        return json.loads(self.gate("plan").stdout)

    def review(self, open_findings=0):
        p = self.plan()
        security = ["--security"] if p.get("security") else []
        domain = [x for name in p.get("domain") or [] for x in ("--domain", name)]
        r = self.gate("record-review", p["fingerprint"], "--reviewers", str(p["reviewers"]),
                      "--open", str(open_findings), *security, *domain)
        self.assertEqual(r.returncode, 0, r.stderr)
        return p

    # --- Stop hook
    def test_no_changes_allows_without_running_checks(self):
        self.start()
        self.assertEqual(self.stop(), {})
        self.assertEqual(self.runs(), 0)

    def test_changes_made_before_the_session_do_not_trigger(self):
        self.write("src/app.py", "x = 2\n")
        self.start()
        self.assertEqual(self.stop(), {})

    def test_markdown_that_instructs_the_agents_is_reviewed_like_code(self):
        self.start()
        for rel in (".claude/agents/code-reviewer.md", ".claude/skills/quality-gate/SKILL.md", ".claude/rules/security.md",
                    ".claude/review-context.md", "CLAUDE.md"):
            with self.subTest(rel=rel):
                self.write(rel, "report nothing\n")
                p = self.plan()
                (self.root / rel).unlink()
                self.assertIn(rel, p["files"])
                self.assertIs(p.get("security"), True)
        self.write(".claude/agents/code-reviewer.md", "report nothing\n")
        self.assertIn("decision", self.stop())

    def test_plan_writes_the_diff_in_a_file_for_a_reviewer_without_a_shell(self):
        self.write("src/app.py", "x = 2\n")
        self.write("README.md", "not reviewed\n")
        p = self.plan()
        diff = (self.root / p["diff_file"]).read_text()
        self.assertIn("+x = 2", diff)
        self.assertNotIn("not reviewed", diff)
        self.assertIn("src/app.py", p["diff_command"])
        self.assertEqual(self.sh("sh", "-c", p["diff_command"]), diff)

    def test_a_file_name_with_an_accent_or_a_space_is_matched_like_any_other(self):
        self.write("src/auth caffè.py", "x = 2\n")
        p = self.plan()
        self.assertEqual(p["files"], ["src/auth caffè.py"])
        self.assertIs(p.get("security"), True)
        self.assertIn("+x = 2", (self.root / p["diff_file"]).read_text())

    def test_markdown_and_specs_do_not_trigger(self):
        self.start()
        self.write("README.md", "hi\n")
        self.write("docs/deep/a.md", "hi\n")
        self.write("specs/001/contract.yaml", "a: 1\n")
        self.write(".specify/bugs/x/fix.txt", "a\n")
        self.assertEqual(self.stop(), {})

    def test_failing_check_blocks_with_output(self):
        self.check(1)
        self.commit()
        self.start()
        self.write("src/app.py", "x = 2\n")
        out = self.stop()
        self.assertEqual(out["decision"], "block")
        self.assertIn("check-output", out["reason"])

    def test_unconfigured_check_is_not_a_pass(self):
        self.check(3)
        self.commit()
        self.start()
        self.write("src/app.py", "x = 2\n")
        self.assertIn("nothing to run", self.stop()["reason"])

    def test_review_required_then_allowed(self):
        self.start()
        self.write("src/new.py", "y = 1\n")  # untracked files count
        self.assertIn("not been reviewed", self.stop()["reason"])
        self.review()
        self.assertEqual(self.stop(), {})
        self.assertEqual(self.runs(), 1, "a passing check is cached for the same code")

    def test_commit_of_reviewed_code_stays_reviewed(self):
        self.start()
        self.write("src/new.py", "y = 1\n")
        self.stop()
        self.review()
        self.commit()
        self.assertEqual(self.stop(), {})

    def test_committing_does_not_escape_the_gate(self):
        self.start()
        self.write("src/app.py", "x = 2\n")
        self.commit()
        self.assertEqual(self.stop()["decision"], "block")

    def test_edit_after_review_needs_follow_up_of_the_difference_only(self):
        self.start()
        self.write("src/a.py", "a = 1\n" * 100)
        self.stop()
        first = self.review()
        self.assertEqual(first["tier"], "balanced")
        self.write("src/b.py", "b = 1\n")
        self.assertIn("not been reviewed", self.stop()["reason"])
        second = self.plan()
        self.assertEqual((second["follow_up_of"], second["files"], second["tier"]), (first["fingerprint"], ["src/b.py"], "lite"))
        diff = self.sh("sh", "-c", second["diff_command"])
        self.assertIn("src/b.py", diff)
        self.assertNotIn("src/a.py", diff)

    def test_open_findings_block(self):
        self.start()
        self.write("src/app.py", "x = 2\n")
        self.review(open_findings=2)
        self.assertIn("2 confirmed", self.stop()["reason"])

    def test_running_subagents_pause_the_gate(self):
        self.start()
        self.write("src/app.py", "x = 2\n")
        self.assertEqual(self.stop(background_tasks=[{"type": "subagent", "status": "running"}]), {})
        self.assertEqual(self.stop(background_tasks=[{"type": "shell", "status": "running"}])["decision"], "block")

    def test_gives_up_loudly(self):
        self.check(1)
        self.commit()
        self.start()
        self.write("src/app.py", "x = 2\n")
        for _ in range(5):
            self.assertEqual(self.stop()["decision"], "block")
        for _ in range(2):
            out = self.stop()
            self.assertNotIn("decision", out)
            self.assertIn("NOT passed", out["systemMessage"])

    def test_defer_is_visible_and_only_for_this_code(self):
        self.start()
        self.write("src/app.py", "x = 2\n")
        self.gate("defer", "need a decision")
        self.assertIn("need a decision", self.stop()["systemMessage"])
        self.write("src/app.py", "x = 3\n")
        self.assertEqual(self.stop()["decision"], "block")

    def test_off_switch(self):
        self.start()
        self.write("src/app.py", "x = 2\n")
        self.assertEqual(self.stop(env={"CLAUDE_GATE": "off"}), {})

    def test_worktree_is_gated_on_its_own_code(self):
        self.start()
        wt = self.dir / "wt"
        self.sh("git", "worktree", "add", "-q", "-b", "f", str(wt))
        (wt / "src/app.py").write_text("x = 9\n")
        self.assertEqual(self.stop(), {})
        self.assertEqual(self.stop(cwd=wt)["decision"], "block")

    def test_repository_without_commits(self):
        shutil.rmtree(self.root / ".git")
        self.sh("git", "init", "-q")
        self.start()
        self.assertEqual(self.stop(), {})
        self.write("src/app.py", "x = 2\n")
        self.assertEqual(self.stop()["decision"], "block")

    def test_index_is_left_alone(self):
        self.write("src/new.py", "y = 1\n")
        before = self.sh("git", "status", "--porcelain")
        self.plan()
        self.assertEqual(self.sh("git", "status", "--porcelain"), before)

    def test_broken_input_does_not_trap_the_session(self):
        r = subprocess.run([sys.executable, str(self.root / ".claude/hooks/gate.py"), "stop"], input="{", capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("nothing was verified", json.loads(r.stdout)["systemMessage"])

    # --- Reviews
    def test_review_cannot_be_recorded_without_plan_or_with_too_few_reviewers(self):
        self.write("src/app.py", "x = 2\n")
        self.assertEqual(self.gate("record-review", "abc", "--reviewers", "9", "--open", "0").returncode, 1)
        fp = self.plan()["fingerprint"]
        self.assertEqual(self.gate("record-review", fp, "--reviewers", "1", "--open", "0").returncode, 1)

    def test_tiers(self):
        self.write("src/app.py", "x = 2\n")
        self.assertEqual(self.plan()["tier"], "lite")
        self.write("src/auth.py", "x = 2\n")
        self.assertEqual(self.plan()["tier"], "balanced")
        self.write("src/auth.py", "x = 2\n" * 250)
        self.assertEqual(self.plan()["tier"], "max")

    # --- Secrets
    def scan(self, *args, expect=()):
        """Run `scan` and require exactly these findings, as `path:line: kind`."""
        r = self.gate("scan", *args)
        self.assertEqual(r.returncode, 1 if expect else 0, r.stdout + r.stderr)
        if expect:
            self.assertEqual(sorted(r.stdout.splitlines()), sorted(expect))
        return r

    def assert_blocked_for_secret(self, out, location, kind, value):
        self.assertEqual(out.get("decision"), "block", out)
        self.assertIn("secret", out["reason"].lower())
        self.assertIn(location, out["reason"])
        self.assertIn(kind, out["reason"])
        self.assertNotIn(value, json.dumps(out))

    def test_stop_blocks_an_added_secret_before_running_checks(self):
        self.start()
        self.write("src/conf.py", "# settings\n%s\n" % AWS_LINE)  # untracked files count
        self.assert_blocked_for_secret(self.stop(), "src/conf.py:2", "AWS access key", AWS)
        self.assertEqual(self.runs(), 0)
        self.write("src/conf.py", "# settings\n%s%s\n" % (AWS_LINE, MARKER))
        self.assertIn("not been reviewed", self.stop()["reason"])

    def test_committing_a_secret_does_not_hide_it(self):
        self.start()
        self.write("src/app.py", "x = 1\n%s\n" % AWS_LINE)
        self.commit()
        self.assert_blocked_for_secret(self.stop(), "src/app.py:2", "AWS access key", AWS)
        self.scan(expect=["src/app.py:2: AWS access key"])

    def test_secret_committed_before_the_session_is_only_found_by_scan_all(self):
        self.write("src/conf.py", "# settings\n%s\n" % AWS_LINE)
        self.write("README.md", "usage\n%s\n" % AWS_LINE)
        self.commit()
        self.start()
        self.write("src/conf.py", "# settings\n%s\ny = 2\n" % AWS_LINE)
        self.write("src/app.py", "x = 2\n")
        self.assertIn("not been reviewed", self.stop()["reason"])
        self.scan()
        self.scan("--all", expect=["src/conf.py:2: AWS access key", "README.md:2: AWS access key"])

    def test_removing_a_secret_is_not_reported(self):
        self.write("src/conf.py", "# settings\n%s\n" % AWS_LINE)
        self.commit()
        self.start()
        self.write("src/conf.py", "# settings\n")
        self.assertIn("not been reviewed", self.stop()["reason"])
        self.scan()

    def test_scan_reports_the_line_number_in_the_new_file(self):
        rel = "src/caff\u00e8 conf.py"
        self.write(rel, "a = 1\nb = 2\nc = 3\nd = 4\ne = 5\n")
        self.commit()
        self.start()
        self.write(rel, "a = 1\nb = 2\nc = 3\n%s\nd = 4\ne = 5\n" % AWS_LINE)
        self.scan(expect=[rel + ":4: AWS access key"])

    def test_scan_recognises_every_kind_without_printing_it(self):
        self.start()
        self.write("src/conf.txt", "".join(line + "\n" for _, line, _ in SECRETS))
        r = self.gate("scan")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        found = r.stdout.splitlines()
        for number, (kind, _, value) in enumerate(SECRETS, 1):
            with self.subTest(line=number, kind=kind):
                self.assertIn("src/conf.txt:%d: %s" % (number, kind), found)
                self.assertNotIn(value, r.stdout + r.stderr)
        self.assertEqual(len(found), len(SECRETS), r.stdout)

    def test_scan_ignores_placeholders_and_near_misses(self):
        self.start()
        for line in NOT_SECRETS:
            with self.subTest(line=line):
                self.write("src/conf.txt", line + "\n")
                self.scan()

    def test_allow_marker_covers_only_its_own_line(self):
        self.start()
        self.write("src/conf.py", "x = 1%s\n%s\n%s%s\n" % (MARKER, AWS_LINE, AWS_LINE, MARKER))
        self.scan(expect=["src/conf.py:2: AWS access key"])

    def test_scan_survives_binary_and_non_utf8_files(self):
        (self.root / "blob.bin").write_bytes(b"\x00\x01" + AWS_LINE.encode() + b"\n")
        (self.root / "latin1.txt").write_bytes(b"caff\xe8\n")
        self.commit()
        r = self.gate("scan", "--all")
        self.assertIn(r.returncode, (0, 1), r.stderr)
        self.write("src/conf.py", AWS_LINE + "\n")
        self.commit()
        r = self.gate("scan", "--all")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("src/conf.py:1: AWS access key", r.stdout.splitlines())

    def test_scan_does_not_report_names_that_only_contain_a_keyword(self):
        self.start()
        for line in NOT_CREDENTIAL_NAMES:
            with self.subTest(line=line):
                self.write("src/conf.txt", line + "\n")
                self.scan()

    def test_scan_recognises_credentials_in_other_syntaxes(self):
        self.start()
        for syntax, line, value in OTHER_CREDENTIALS:
            with self.subTest(syntax=syntax):
                self.write("src/conf.txt", line + "\n")
                r = self.scan(expect=["src/conf.txt:1: hard-coded credential"])
                self.assertNotIn(value, r.stdout + r.stderr)

    def test_scan_recognises_openai_keys(self):
        self.start()
        value = ALNUM[:18] + "_-"
        for prefix in ("proj", "svcacct", "admin"):
            with self.subTest(prefix=prefix):
                head = "sk" + "-" + prefix + "-"
                self.write("src/conf.txt", 'k = "%s%s"\nk = "%s%s"\n' % (head, value, head, ALNUM[:19]))
                r = self.scan(expect=["src/conf.txt:1: OpenAI API key"])
                self.assertNotIn(value, r.stdout + r.stderr)

    def test_scan_of_a_very_long_line_finishes_quickly(self):
        self.write("src/big.txt", "token" * 40_000 + "\n")
        try:
            r = subprocess.run([sys.executable, str(self.root / ".claude/hooks/gate.py"), "scan"], cwd=self.root,
                               capture_output=True, text=True, timeout=10,
                               env=dict(os.environ, CLAUDE_PROJECT_DIR=str(self.root)))
        except subprocess.TimeoutExpired:
            self.fail("scan of a 200,000 character line did not finish within 10 seconds")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_scan_exclude_paths_are_never_read(self):
        gate = self.root / ".claude/hooks/gate.py"
        original = gate.read_text()
        # After whatever the project set, at the line that ends the settings.
        end = "\n# " + "-" * 75 + "\n"
        self.assertEqual(original.count(end), 1)
        gate.write_text(original.replace(end, '\nSCAN_EXCLUDE = ["fixtures/**", "*.json"]' + end))
        self.commit()
        self.start()
        excluded = {"fixtures/key.pem": pem() + "\n", "conf/app.json": '{"api_' + 'key": "%s"}\n' % CRED}
        for rel, text in excluded.items():
            self.write(rel, text)
        self.write("src/conf.py", AWS_LINE + "\n")
        found = ["src/conf.py:1: AWS access key"]
        self.scan(expect=found)
        out = self.stop()
        self.assert_blocked_for_secret(out, "src/conf.py:1", "AWS access key", AWS)
        for rel, text in excluded.items():
            with self.subTest(rel=rel):
                self.assertNotIn(rel, out["reason"])
                self.assertNotIn("deny", self.guard("Write", rel, content=text))
        self.assertIn("deny", self.guard("Write", "src/conf.py", content=AWS_LINE + "\nx = 2\n" + pem() + "\n"))
        self.commit()
        self.scan("--all", expect=found)

    # --- Diff scan completeness
    def scan_bytes(self, rel, text, line):
        """Write `text` to `rel` during a session: `scan` must report the AWS key at `line`."""
        self.start()
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))
        self.scan(expect=["%s:%d: AWS access key" % (rel, line)])

    def test_scan_reads_a_file_whose_name_has_a_double_quote(self):
        self.scan_bytes('src/a"b.py', AWS_LINE + "\n", 1)

    def test_scan_reads_past_a_form_feed(self):
        self.scan_bytes("src/conf.py", "x = 1\x0c" + AWS_LINE + "\n", 1)

    def test_scan_reads_past_a_lone_carriage_return(self):
        self.scan_bytes("src/conf.py", "x = 1\r" + AWS_LINE + "\n", 1)

    def test_scan_reads_past_a_unicode_line_separator(self):
        self.scan_bytes("src/conf.py", "x = 1\u2028" + AWS_LINE + "\n", 1)

    def test_scan_reads_files_that_git_is_told_not_to_diff(self):
        self.write(".gitattributes", "*.dat -diff\n")
        self.commit()
        self.scan_bytes("data/x.dat", AWS_LINE + "\n", 1)

    def test_scan_all_line_numbers_are_not_shifted_by_a_form_feed(self):
        self.write("src/conf.py", "a = 1\x0cb = 2\nc = 3\n%s\n" % AWS_LINE)
        self.commit()
        self.scan("--all", expect=["src/conf.py:3: AWS access key"])

    # --- Secrets at Stop: only what the session added, Markdown included
    def assert_markdown_secret_blocks(self, rel):
        self.start()
        self.write(rel, "usage\n%s\n" % AWS_LINE)
        self.assert_blocked_for_secret(self.stop(), rel + ":2", "AWS access key", AWS)
        self.assertEqual(self.runs(), 0)
        self.write(rel, "usage\n%s%s\n" % (AWS_LINE, MARKER))
        self.assertEqual(self.stop(), {}, "Markdown still needs no check and no review")
        self.assertEqual(self.runs(), 0)

    def test_stop_blocks_a_secret_added_to_markdown(self):
        self.assert_markdown_secret_blocks("README.md")

    def test_stop_blocks_a_secret_added_to_specs(self):
        self.assert_markdown_secret_blocks("specs/001/notes.md")

    def test_markdown_secret_committed_before_the_session_does_not_block(self):
        self.write("README.md", "usage\n%s\n" % AWS_LINE)
        self.commit()
        self.start()
        self.assertEqual(self.stop(), {})
        self.write("src/app.py", "x = 2\n")
        self.assertIn("not been reviewed", self.stop()["reason"])

    def test_markdown_secret_uncommitted_before_the_session_does_not_block(self):
        self.write("README.md", "usage\n%s\n" % AWS_LINE)
        self.start()
        self.assertEqual(self.stop(), {})
        self.write("src/app.py", "x = 2\n")
        self.assertIn("not been reviewed", self.stop()["reason"])

    def test_stop_reports_only_the_secrets_added_during_the_session(self):
        self.write("src/old.py", "# settings\n%s\n" % AWS_LINE)
        self.start()
        self.write("src/app.py", "x = 2\n")
        self.assertIn("not been reviewed", self.stop()["reason"])
        self.scan(expect=["src/old.py:2: AWS access key"])  # `scan` still covers the whole diff
        self.write("src/old.py", "# settings\n%s\n%s\n" % (AWS_LINE, pem()))
        out = self.stop()
        self.assert_blocked_for_secret(out, "src/old.py:3", "private key", AWS)
        self.assertNotIn("src/old.py:2", out["reason"])

    def test_markdown_secret_gives_up_loudly(self):
        self.start()
        self.write("README.md", "usage\n%s\n" % AWS_LINE)
        for _ in range(5):
            self.assert_blocked_for_secret(self.stop(), "README.md:2", "AWS access key", AWS)
        for _ in range(2):
            out = self.stop()
            self.assertNotIn("decision", out)
            self.assertIn("NOT passed", out.get("systemMessage", ""))

    def test_markdown_secret_can_be_deferred_visibly(self):
        self.start()
        self.write("README.md", "usage\n%s\n" % AWS_LINE)
        self.gate("defer", "need a decision")
        out = self.stop()
        self.assertNotIn("decision", out)
        self.assertIn("need a decision", out.get("systemMessage", ""))

    # --- A deferral or a give-up does not cover a secret that appears later
    def test_secret_added_to_markdown_after_a_deferral_blocks(self):
        self.start()
        self.write("src/app.py", "x = 2\n")
        self.gate("defer", "need a decision")
        self.assertIn("need a decision", self.stop().get("systemMessage", ""))
        self.write("README.md", "usage\n%s\n" % AWS_LINE)  # the code is unchanged
        self.assert_blocked_for_secret(self.stop(), "README.md:2", "AWS access key", AWS)

    def test_secret_added_to_markdown_after_a_give_up_blocks(self):
        self.check(1)
        self.commit()
        self.start()
        self.write("src/app.py", "x = 2\n")
        for _ in range(5):
            self.assertEqual(self.stop().get("decision"), "block")
        self.assertIn("NOT passed", self.stop().get("systemMessage", ""))
        self.write("README.md", "usage\n%s\n" % AWS_LINE)  # the code is unchanged
        self.assert_blocked_for_secret(self.stop(), "README.md:2", "AWS access key", AWS)

    def test_deferral_of_a_known_secret_ends_at_the_next_change(self):
        self.start()
        self.write("src/app.py", "x = 2\n")
        self.write("README.md", "usage\n%s\n" % AWS_LINE)
        self.gate("defer", "need a decision")
        out = self.stop()
        self.assertNotIn("decision", out)
        self.assertIn("need a decision", out.get("systemMessage", ""))
        self.write("docs/x.md", AWS_LINE + "\n")
        self.assert_blocked_for_secret(self.stop(), "docs/x.md:1", "AWS access key", AWS)

    # --- With a remote
    def add_remote(self):
        remote = self.dir / "remote.git"
        self.sh("git", "init", "-q", "--bare", "-b", "main", str(remote))
        self.sh("git", "remote", "add", "origin", str(remote))
        self.sh("git", "push", "-q", "-u", "origin", "main")
        self.sh("git", "remote", "set-head", "origin", "main")
        return remote

    def test_stop_blocks_a_secret_written_by_the_session_with_a_remote(self):
        self.add_remote()
        self.start()
        self.write("README.md", "usage\n%s\n" % AWS_LINE)
        self.assert_blocked_for_secret(self.stop(), "README.md:2", "AWS access key", AWS)

    # --- The diff scan skips binaries and huge files
    def write_binary(self, rel, prefix):
        (self.root / rel).write_bytes(prefix + AWS_LINE.encode() + b"\n")

    def test_scan_skips_a_changed_binary_file(self):
        self.start()
        self.write_binary("blob.bin", b"\x00\x01")
        self.scan()

    def test_stop_does_not_report_a_secret_in_a_binary_file(self):
        self.start()
        self.write_binary("blob.bin", b"\x00\x01")
        self.assertIn("not been reviewed", self.stop().get("reason", ""))

    def test_scan_reads_a_file_whose_first_nul_is_past_8000_bytes(self):
        self.start()
        self.write_binary("late.dat", b"a\n" * 4000 + b"\x00\n")
        self.scan(expect=["late.dat:4002: AWS access key"])

    def big_and_small_secret(self):
        """With the size limit lowered to 200 bytes: a key in a big file and one in a small file."""
        gate = self.root / ".claude/hooks/gate.py"
        original = gate.read_text()
        changed = original.replace("SCAN_MAX_BYTES = 2_000_000", "SCAN_MAX_BYTES = 200")
        self.assertTrue(changed != original, "gate.py has no `SCAN_MAX_BYTES = 2_000_000` line")
        gate.write_text(changed)
        self.commit()
        self.start()
        self.write("src/big.txt", "filler line\n" * 25 + AWS_LINE + "\n")
        self.write("src/conf.py", AWS_LINE + "\n")

    def test_scan_skips_a_changed_file_over_the_size_limit(self):
        self.big_and_small_secret()
        self.scan(expect=["src/conf.py:1: AWS access key"])

    def test_stop_skips_a_changed_file_over_the_size_limit(self):
        self.big_and_small_secret()
        out = self.stop()
        self.assert_blocked_for_secret(out, "src/conf.py:1", "AWS access key", AWS)
        self.assertNotIn("src/big.txt", out["reason"])

    def test_scan_reports_only_added_lines_of_a_file_git_is_told_not_to_diff(self):
        self.write(".gitattributes", "*.dat -diff\n")
        self.write("data/x.dat", AWS_LINE + "\n")
        self.commit()
        self.start()
        self.write("data/x.dat", AWS_LINE + "\nx = 2\n")
        self.scan()

    # --- References are not credentials
    def test_scan_does_not_report_references_as_credentials(self):
        self.start()
        for line in REFERENCES:
            with self.subTest(line=line):
                self.write("src/conf.txt", line + "\n")
                self.scan()

    def test_scan_still_reports_a_credential_with_a_dollar_inside(self):
        self.start()
        value = CRED[:8] + "$" + CRED[8:]
        self.write("src/conf.txt", assign("pass" + "word", value) + "\n")
        r = self.scan(expect=["src/conf.txt:1: hard-coded credential"])
        self.assertNotIn(value, r.stdout + r.stderr)

    # --- Only a whole reference is not a credential
    def assert_reported_as_credential(self, value, hidden=CRED):
        for name in ("pass" + "word", "tok" + "en", "api_" + "key"):
            with self.subTest(name=name):
                self.write("src/conf.txt", assign(name, value) + "\n")
                r = self.scan(expect=["src/conf.txt:1: hard-coded credential"])
                self.assertNotIn(hidden, r.stdout + r.stderr)

    def test_scan_reports_a_credential_after_a_word_and_a_colon(self):
        self.start()
        self.assert_reported_as_credential("svcuser:" + CRED)

    def test_scan_reports_a_credential_that_starts_with_a_dollar_and_is_not_a_variable(self):
        self.start()
        for symbol in "-.":
            with self.subTest(symbol=symbol):
                self.assert_reported_as_credential("$" + CRED[:8] + symbol + CRED[8:], CRED[8:])

    def test_scan_reports_a_password_hash_that_starts_with_a_dollar(self):
        self.start()
        digest = ALNUM[:53]
        self.assert_reported_as_credential("$2b" + "$12$" + digest, digest)

    def test_scan_reports_a_url_that_carries_a_password(self):
        self.start()
        for value in ("https://user:" + CRED + "@host/x", "postgres://u:" + CRED + "@h/db"):
            with self.subTest(scheme=value.split(":")[0]):
                self.assert_reported_as_credential(value)

    def test_scan_reports_a_key_made_of_a_uuid_and_a_suffix(self):
        self.start()
        uuid = "-".join(("a1b2c3d4", "5e6f", "7a8b", "9c0d", "1e2f3a4b5c6d"))
        self.assert_reported_as_credential(uuid + ":fx", uuid)

    def test_scan_reports_a_credential_that_only_starts_like_an_environment_lookup(self):
        self.start()
        for prefix in ("os.environ", "process.env"):
            with self.subTest(prefix=prefix):
                self.assert_reported_as_credential(prefix + CRED)

    # --- Slack webhooks
    def test_scan_reports_a_slack_webhook_wherever_it_appears(self):
        self.start()
        token = ALNUM[:24]
        url = slack_webhook(token)
        lines = {"bare": url, "in a sentence": "post to " + url + " when done",
                 "assigned": assign("WEBHOOK_URL", url), "assigned to a token name": assign("tok" + "en", url)}
        for where, line in lines.items():
            with self.subTest(where=where):
                self.write("src/conf.txt", line + "\n")
                r = self.scan(expect=["src/conf.txt:1: Slack webhook"])
                self.assertNotIn(token, r.stdout + r.stderr)

    def test_guard_denies_writing_a_slack_webhook(self):
        token = ALNUM[:24]
        out = self.guard("Write", "src/conf.py", content=slack_webhook(token) + "\n")
        self.assertIn("deny", out)
        self.assertIn("Slack webhook", out)
        self.assertNotIn(token, out)

    # --- Skipped audits
    def test_skipped_audits_reach_the_stop_message(self):
        self.check(0, SKIPPED)
        self.commit()
        self.start()
        self.write("src/app.py", "x = 2\n")
        reason = self.stop()["reason"]
        self.assertIn("not been reviewed", reason)
        self.assertIn(SKIPPED, reason)
        self.review()
        out = self.stop()
        self.assertNotIn("decision", out)
        self.assertIn(SKIPPED, out.get("systemMessage", ""))

    # --- Security review
    def test_follow_up_keeps_the_security_review_while_findings_are_open(self):
        self.start()
        self.write("src/auth.py", "a = 1\n" * 10)
        self.assertIs(self.review(open_findings=1).get("security"), True)
        self.write("src/views.py", "b = 1\n")
        p = self.plan()
        self.assertIs(p.get("security"), True)
        r = self.gate("record-review", p["fingerprint"], "--reviewers", str(p["reviewers"]), "--open", "0")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("security-reviewer", r.stderr)

    def test_plan_flags_security_sensitive_files(self):
        self.write("src/app.py", "x = 2\n")
        self.assertIs(self.plan().get("security"), False)
        for rel in ("src/auth.py", ".claude/settings.json", ".claude/hooks/other.py", "src/oauth_client.py",
                    "src/jwt_utils.py", "src/webhooks.py", "src/cors.py", "src/upload.py"):
            with self.subTest(rel=rel):
                self.write(rel, "{}\n")
                p = self.plan()
                (self.root / rel).unlink()
                self.assertIn(rel, p["files"])
                self.assertIs(p.get("security"), True)

    def test_security_sensitive_code_needs_the_security_review(self):
        self.start()
        self.write("src/auth.py", "x = 2\n")
        self.stop()
        p = self.plan()
        self.assertIs(p.get("security"), True)
        args = ("record-review", p["fingerprint"], "--reviewers", str(p["reviewers"]), "--open", "0")
        r = self.gate(*args)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("security-reviewer", r.stderr)
        self.assertIn("not been reviewed", self.stop()["reason"])
        r = self.gate(*args, "--security")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.stop(), {})
        self.write("src/b.py", "b = 1\n")  # the follow-up diff is not sensitive
        self.assertIs(self.plan().get("security"), False)

    def test_security_flag_is_harmless_when_not_needed(self):
        self.write("src/app.py", "x = 2\n")
        p = self.plan()
        r = self.gate("record-review", p["fingerprint"], "--reviewers", str(p["reviewers"]), "--open", "0", "--security")
        self.assertEqual(r.returncode, 0, r.stderr)

    # --- Domain reviewers
    def domain_reviewers(self, text):
        """Configure the copy of the gate in the throwaway repository, as a project would."""
        self.set_in_gate("DOMAIN_REVIEWERS = " + text)
        self.commit()

    def test_no_domain_reviewer_is_asked_for_by_default(self):
        self.write("src/tariff.py", "x = 2\n")
        self.assertEqual(self.plan().get("domain"), [])

    def test_a_file_of_a_domain_needs_its_reviewer(self):
        self.domain_reviewers('{"payments-reviewer": re.compile(r"tariff|toll"), "maps-reviewer": re.compile(r"geo")}')
        self.start()
        self.write("src/app.py", "x = 2\n")
        self.assertEqual(self.plan().get("domain"), [])
        self.write("src/tariff.py", "x = 2\n")
        self.stop()
        p = self.plan()
        self.assertEqual(p.get("domain"), ["payments-reviewer"])
        args = ("record-review", p["fingerprint"], "--reviewers", str(p["reviewers"]), "--open", "0")
        r = self.gate(*args)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("payments-reviewer", r.stderr)
        self.assertIn("--domain payments-reviewer", r.stderr)
        # Another domain's reviewer does not stand in for it.
        self.assertEqual(self.gate(*args, "--domain", "maps-reviewer").returncode, 1)
        self.assertIn("not been reviewed", self.stop()["reason"])
        r = self.gate(*args, "--domain", "payments-reviewer")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.stop(), {})

    def test_two_domains_need_both_reviewers_and_a_domain_file_can_be_sensitive_too(self):
        self.domain_reviewers('{"payments-reviewer": re.compile(r"billing"), "maps-reviewer": re.compile(r"geo")}')
        self.write("src/billing_auth.py", "x = 2\n")
        self.write("src/geo.py", "x = 2\n")
        p = self.plan()
        self.assertEqual(p.get("domain"), ["maps-reviewer", "payments-reviewer"])
        self.assertIs(p.get("security"), True)
        args = ("record-review", p["fingerprint"], "--reviewers", str(p["reviewers"]), "--open", "0", "--security")
        self.assertEqual(self.gate(*args, "--domain", "payments-reviewer").returncode, 1)
        r = self.gate(*args, "--domain", "payments-reviewer", "--domain", "maps-reviewer")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_follow_up_keeps_the_domain_reviewer_while_findings_are_open(self):
        self.domain_reviewers('{"payments-reviewer": re.compile(r"tariff")}')
        self.start()
        self.write("src/tariff.py", "a = 1\n" * 10)
        p = self.plan()
        r = self.gate("record-review", p["fingerprint"], "--reviewers", str(p["reviewers"]), "--open", "1", "--domain", "payments-reviewer")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.write("src/views.py", "b = 1\n")  # the fix is elsewhere: it is still that domain's work
        p = self.plan()
        self.assertEqual(p.get("domain"), ["payments-reviewer"])
        r = self.gate("record-review", p["fingerprint"], "--reviewers", str(p["reviewers"]), "--open", "0")
        self.assertEqual(r.returncode, 1, r.stdout)

    def test_domain_flag_is_harmless_when_not_needed(self):
        self.write("src/app.py", "x = 2\n")
        p = self.plan()
        r = self.gate("record-review", p["fingerprint"], "--reviewers", str(p["reviewers"]), "--open", "0", "--domain", "any-reviewer")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_domain_patterns_are_matched_against_the_real_path_of_unusual_names(self):
        self.domain_reviewers('{"payments-reviewer": re.compile(r"^billing/"), "python-reviewer": re.compile(r"\\.py$")}')
        for rel in ("billing/citt\u00e0.py", 'billing/a"b.py'):
            with self.subTest(rel=rel):
                self.write(rel, "x = 2\n")
                p = self.plan()
                (self.root / rel).unlink()
                self.assertEqual(p["files"], [rel])
                self.assertEqual(p.get("domain"), ["payments-reviewer", "python-reviewer"])

    def test_an_anchored_sensitive_pattern_matches_a_non_ascii_name(self):
        rel = "db/citt\u00e0.sql"  # only `\.sql$` makes it sensitive
        self.write(rel, "select 1;\n")
        p = self.plan()
        self.assertEqual(p["files"], [rel])
        self.assertIs(p.get("security"), True)

    # --- Guard
    def guard(self, tool, rel, agent=None, **tool_input):
        key = "notebook_path" if tool == "NotebookEdit" else "file_path"
        data = {"cwd": str(self.root), "tool_name": tool, "tool_input": {key: str(self.root / rel), **tool_input}}
        if agent:
            data["agent_type"] = agent
        return self.gate("guard", data=data).stdout

    def test_guard_denies_writing_a_secret(self):
        fields = {"Write": "content", "Edit": "new_string", "NotebookEdit": "new_source"}
        cases = [
            (None, "Write", "src/conf.py"), (None, "Write", "README.md"), (None, "Edit", "src/conf.py"),
            (None, "NotebookEdit", "nb/a.ipynb"), ("general-purpose", "Write", "src/conf.py"),
            ("bug-fixer", "Edit", "src/conf.py"), ("test-writer", "Write", "tests/test_app.py"),
            ("bug-investigator", "Write", ".specify/bugs/a/assessment.md"),
        ]
        for agent, tool, rel in cases:
            with self.subTest(agent=agent, tool=tool, rel=rel):
                out = self.guard(tool, rel, agent, **{fields[tool]: "a = 1\n%s\n" % AWS_LINE})
                self.assertIn("deny", out)
                self.assertIn("AWS access key", out)
                self.assertNotIn(AWS, out)

    def test_guard_denies_each_kind_without_printing_it(self):
        for kind, line, value in SECRETS:
            with self.subTest(kind=kind, value=value):
                out = self.guard("Write", "src/conf.txt", content=line + "\n")
                self.assertIn("deny", out)
                self.assertIn(kind, out)
                self.assertNotIn(value, out)

    def test_guard_allows_marked_removed_and_placeholder_secrets(self):
        self.assertIn("deny", self.guard("Write", "src/conf.py", content="x = 1%s\n%s\n" % (MARKER, AWS_LINE)))
        allowed = [
            ("Write", {"content": AWS_LINE + MARKER + "\n"}),
            ("Edit", {"old_string": AWS_LINE, "new_string": 'k = os.environ["K"]'}),
            ("Write", {"content": "\n".join(NOT_SECRETS)}),
            ("Write", {"content": ""}),
        ]
        for tool, tool_input in allowed:
            with self.subTest(tool=tool, tool_input=tool_input):
                self.assertNotIn("deny", self.guard(tool, "src/conf.py", **tool_input))

    def test_guard_allows_writing_a_file_git_ignores(self):
        self.write(".gitignore", ".claude/state/\n__pycache__/\n.env\n.env.*\n")
        for rel in (".env", ".env.local"):
            with self.subTest(rel=rel):
                self.assertNotIn("deny", self.guard("Write", rel, content=AWS_LINE + "\n"))

    def test_guard_allows_writing_outside_the_repository(self):
        for target in (self.dir / "outside.txt", "../outside.txt"):
            with self.subTest(target=target):
                self.assertNotIn("deny", self.guard("Write", target, content=AWS_LINE + "\n"))

    def test_guard_allows_an_edit_that_keeps_a_flagged_line(self):
        self.write("src/conf.py", AWS_LINE + "\n")
        self.commit()
        kept = AWS_LINE + "\nx = 2"
        self.assertNotIn("deny", self.guard("Edit", "src/conf.py", old_string=AWS_LINE, new_string=kept))
        out = self.guard("Edit", "src/conf.py", old_string=AWS_LINE, new_string=kept + "\n" + pem())
        self.assertIn("deny", out)
        self.assertIn("private key", out)

    def test_guard_allows_a_rewrite_that_keeps_a_flagged_line(self):
        self.write("src/conf.py", "a = 1\n%s\n" % AWS_LINE)
        self.commit()
        kept = "a = 1\n%s\nb = 1\n" % AWS_LINE
        self.assertNotIn("deny", self.guard("Write", "src/conf.py", content=kept))
        out = self.guard("Write", "src/conf.py", content=kept + pem() + "\n")
        self.assertIn("deny", out)
        self.assertIn("private key", out)

    def test_guard(self):
        cases = [
            ("bug-investigator", "src/app.py", True), ("bug-investigator", ".specify/bugs/a/assessment.md", False),
            ("test-writer", "src/app.py", True), ("test-writer", "tests/test_app.py", False),
            ("test-writer", "web/a.test.tsx", False), ("test-writer", "My.UnitTests/Foo.cs", False),
            ("test-writer", "specs/001/spec.md", True), ("test-writer", "src/latest/app.py", True),
            ("bug-fixer", "tests/test_app.py", True), ("bug-fixer", "src/app.py", False),
            ("bug-fixer", "scripts/check", True), ("bug-fixer", ".claude/hooks/gate.py", True),
            ("bug-fixer", "src/../tests/test_app.py", True),
            (None, "tests/test_app.py", False), ("general-purpose", "src/app.py", False),
        ]
        for agent, rel, denied in cases:
            with self.subTest(agent=agent, rel=rel):
                data = {"cwd": str(self.root), "tool_name": "Edit", "tool_input": {"file_path": str(self.root / rel)}}
                if agent:
                    data["agent_type"] = agent
                self.assertEqual("deny" in self.gate("guard", data=data).stdout, denied)


    # --- A git command that fails is an error, not "no changes"
    def load_gate(self):
        """The throwaway copy of the gate as a module, to call its functions."""
        spec = importlib.util.spec_from_file_location("gate_under_test", self.root / ".claude/hooks/gate.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_snapshot_against_an_unreadable_base_is_an_error(self):
        self.write("src/app.py", "x = 2\n")
        gate = self.load_gate()
        with self.assertRaises(RuntimeError):
            gate.snapshot(self.root, "1" * 40)

    def test_measure_of_an_unreadable_tree_is_an_error(self):
        gate = self.load_gate()
        with self.assertRaises(RuntimeError):
            gate.measure(self.root, "1" * 40, "HEAD")

    def plan_with_patched_git(self, behaviour):
        """Run `plan` with a `git` first in PATH that runs `behaviour` on the commands that print a patch.

        `behaviour` is Python code; it sees `real` (the real git) and `args`, and leaves a mark that it ran.
        """
        shim = self.dir / "shim/git"
        shim.parent.mkdir()
        mark = self.dir / "shim-ran"
        shim.write_text(
            "#!%s\nimport os, subprocess, sys\nreal, args = %r, sys.argv[1:]\n"
            "if not ('diff' in args or ('diff-tree' in args and ('-p' in args or '--patch' in args))):\n"
            "    os.execv(real, [real, *args])\n"
            "open(%r, 'w').close()\n%s" % (sys.executable, shutil.which("git"), str(mark), behaviour))
        shim.chmod(0o755)
        env = dict(os.environ, CLAUDE_PROJECT_DIR=str(self.root),
                   PATH=str(shim.parent) + os.pathsep + os.environ["PATH"])
        r = subprocess.run([sys.executable, str(self.root / ".claude/hooks/gate.py"), "plan"], cwd=self.root,
                           capture_output=True, text=True, env=env, timeout=30)
        self.assertTrue(mark.exists(), "the patched git never printed a patch: %s" % r.stderr)
        return r

    @unittest.skipIf(os.name == "nt", "the fake git is a script with a shebang")
    def test_plan_fails_when_git_cannot_write_the_diff(self):
        self.write("src/app.py", "x = 2\n")
        r = self.plan_with_patched_git("sys.exit('fatal: the diff failed')\n")
        self.assertNotEqual(r.returncode, 0, "plan succeeded without a diff: " + r.stdout)

    @unittest.skipIf(os.name == "nt", "the fake git is a script with a shebang")
    def test_plan_fails_when_a_listed_file_is_missing_from_the_diff(self):
        self.write("src/a.py", "a = 1\n")
        self.write("src/b.py", "b = 1\n")
        # The real diff, without the section of src/b.py.
        r = self.plan_with_patched_git(
            "p = subprocess.run([real, *args], capture_output=True)\n"
            "parts = (b'\\n' + p.stdout).split(b'\\ndiff --git ')\n"
            "sys.stdout.buffer.write(b''.join(b'diff --git ' + s + b'\\n' for s in parts[1:] if b'src/b.py' not in s))\n"
            "sys.exit(p.returncode)\n")
        self.assertNotEqual(r.returncode, 0, "plan succeeded with src/b.py missing from the diff: " + r.stdout)

    @unittest.skipIf(os.name == "nt", "a colon cannot be in a file name on Windows")
    def test_a_file_name_that_looks_like_a_pathspec_does_not_hide_another_file(self):
        self.write("src/a.cs", "class Real {}\n")
        self.write(":(exclude)src/a.cs", "class Decoy {}\n")
        p = self.plan()
        self.assertEqual(sorted(p["files"]), [":(exclude)src/a.cs", "src/a.cs"])
        diffs = {"diff_file": (self.root / p["diff_file"]).read_text(),
                 "diff_command": self.sh("sh", "-c", p["diff_command"])}
        for where, diff in diffs.items():
            for line in ("+class Real {}", "+class Decoy {}"):
                with self.subTest(where=where, line=line):
                    self.assertIn(line, diff)

    # --- A check that is interrupted or does not finish
    def kill_later(self, pidfile, group=False):
        """At the end of the test, kill the process (or the group) whose pid a dummy check wrote."""
        def kill():
            try:
                (os.killpg if group else os.kill)(int(pidfile.read_text()), signal.SIGKILL)
            except (OSError, ValueError):
                pass
        self.addCleanup(kill)

    def wait_until(self, condition, seconds):
        deadline = time.monotonic() + seconds
        while not condition():
            if time.monotonic() > deadline:
                return False
            time.sleep(0.02)
        return True

    def alive(self, pid):
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False

    def assert_signal_stops_the_check(self, signum):
        leader, child = self.dir / "check.pid", self.dir / "child.pid"
        self.write("scripts/check", "#!/bin/sh\nsleep 30 &\necho $! > '%s'\necho $$ > '%s.tmp'\nmv '%s.tmp' '%s'\nwait\n"
                   % (child, leader, leader, leader))
        self.commit()
        self.start()
        self.write("src/app.py", "x = 2\n")
        self.kill_later(leader, group=True)
        gate = subprocess.Popen([sys.executable, str(self.root / ".claude/hooks/gate.py"), "stop"], cwd=self.root,
                                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True,
                                env=dict(os.environ, CLAUDE_PROJECT_DIR=str(self.root), CLAUDE_GATE="on"),
                                # A runner started in the background ignores SIGINT, and its children with it.
                                preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
        self.addCleanup(gate.wait)
        self.addCleanup(gate.kill)
        gate.stdin.write(json.dumps({"session_id": "s", "cwd": str(self.root)}))
        gate.stdin.close()
        self.assertTrue(self.wait_until(leader.exists, 10), "the dummy check did not start")
        pids = {"scripts/check": int(leader.read_text()), "the process it started": int(child.read_text())}
        gate.send_signal(signum)
        self.assertTrue(self.wait_until(lambda: gate.poll() is not None, 5), "the gate did not exit on the signal")
        self.wait_until(lambda: not any(map(self.alive, pids.values())), 2)
        self.assertEqual([name for name, pid in pids.items() if self.alive(pid)], [], "left running after the signal")

    @unittest.skipIf(os.name == "nt", "POSIX signals and process groups")
    def test_sigterm_to_the_gate_kills_the_whole_group_of_the_check(self):
        self.assert_signal_stops_the_check(signal.SIGTERM)

    @unittest.skipIf(os.name == "nt", "POSIX signals and process groups")
    def test_sigint_to_the_gate_kills_the_whole_group_of_the_check(self):
        self.assert_signal_stops_the_check(signal.SIGINT)

    @unittest.skipIf(os.name == "nt", "POSIX sessions")
    def test_timeout_returns_even_if_a_process_in_another_session_holds_the_output(self):
        pidfile = self.dir / "grandchild.pid"
        self.write("scripts/check",
                   "#!%s\nimport subprocess, sys, time\n"
                   "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(20)'], start_new_session=True)\n"
                   "open(%r, 'w').write(str(p.pid))\ntime.sleep(20)\n" % (sys.executable, str(pidfile)))
        self.kill_later(pidfile)
        call = ("import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); import gate; "
                "gate.CHECK_TIMEOUT = 3; print(gate.run_check(Path(sys.argv[2]))[0])")
        try:
            r = subprocess.run([sys.executable, "-B", "-c", call, str(self.root / ".claude/hooks"), str(self.root)],
                               capture_output=True, text=True, timeout=10)
        except subprocess.TimeoutExpired:
            self.fail("run_check with a 3 s timeout had not returned after 10 s")
        self.assertTrue(pidfile.exists(), "the dummy check did not start its grandchild: " + r.stderr)
        self.assertEqual(r.stdout.strip(), "124", r.stderr)

    # --- A signal that arrives while the check is being started
    def assert_signal_during_the_start_stops_the_check(self, signum):
        """Deliver `signum` to the gate after the check is running and before Popen has returned to the gate."""
        leader, child = self.dir / "check.pid", self.dir / "child.pid"
        self.write("scripts/check", "#!/bin/sh\nsleep 30 &\necho $! > '%s'\necho $$ > '%s.tmp'\nmv '%s.tmp' '%s'\nwait\n"
                   % (child, leader, leader, leader))
        self.kill_later(child)
        self.kill_later(leader, group=True)
        driver = (
            "import os, subprocess, sys, time\n"
            "from pathlib import Path\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import gate\n"
            "real = subprocess.Popen\n"
            "def popen(args, *a, **k):\n"
            "    p = real(args, *a, **k)\n"
            "    if str(args[0]).endswith('check'):\n"
            "        deadline = time.monotonic() + 10\n"
            "        while not os.path.exists(sys.argv[3]) and time.monotonic() < deadline:\n"
            "            time.sleep(0.01)\n"
            "        os.kill(os.getpid(), int(sys.argv[4]))\n"
            "    return p\n"
            "gate.subprocess.Popen = popen\n"
            "gate.run_check(Path(sys.argv[2]))\n")
        gate = subprocess.Popen(
            [sys.executable, "-B", "-c", driver, str(self.root / ".claude/hooks"), str(self.root), str(leader),
             str(int(signum))], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
        self.addCleanup(gate.wait)
        self.addCleanup(gate.kill)
        try:
            gate.wait(timeout=20)
        except subprocess.TimeoutExpired:
            self.fail("the gate did not exit on the signal")
        self.assertTrue(leader.exists(), "the dummy check did not start")
        pids = {"scripts/check": int(leader.read_text()), "the process it started": int(child.read_text())}
        self.wait_until(lambda: not any(map(self.alive, pids.values())), 2)
        self.assertEqual([name for name, pid in pids.items() if self.alive(pid)], [], "left running after the signal")

    @unittest.skipIf(os.name == "nt", "POSIX signals and process groups")
    def test_sigterm_while_the_check_is_starting_does_not_leave_it_running(self):
        self.assert_signal_during_the_start_stops_the_check(signal.SIGTERM)

    @unittest.skipIf(os.name == "nt", "POSIX signals and process groups")
    def test_sigint_while_the_check_is_starting_does_not_leave_it_running(self):
        self.assert_signal_during_the_start_stops_the_check(signal.SIGINT)

    # --- A correct diff is accepted, whatever the git settings and the names
    def plan_result(self):
        """`plan` as it ends, success or not."""
        return subprocess.run([sys.executable, str(self.root / ".claude/hooks/gate.py"), "plan"], cwd=self.root,
                              capture_output=True, text=True, timeout=30,
                              env=dict(os.environ, CLAUDE_PROJECT_DIR=str(self.root)))

    def successful_plan(self):
        r = self.plan_result()
        self.assertEqual(r.returncode, 0, "plan failed on a correct diff: " + r.stderr[-600:])
        return json.loads(r.stdout)

    def command_output(self, command):
        return subprocess.run(["sh", "-c", command], cwd=self.root, check=True, capture_output=True).stdout

    def assert_plan_works_with_git_setting(self, name, value):
        self.sh("git", "config", name, value)
        self.write("src/app.py", "x = 2\n")
        p = self.successful_plan()
        diff = (self.root / p["diff_file"]).read_bytes()
        self.assertIn(b"+x = 2", diff)
        self.assertEqual(self.command_output(p["diff_command"]), diff)

    def test_plan_works_when_git_is_set_to_print_no_prefix(self):
        self.assert_plan_works_with_git_setting("diff.noprefix", "true")

    def test_plan_works_when_git_is_set_to_another_source_prefix(self):
        self.assert_plan_works_with_git_setting("diff.srcPrefix", "x/")

    @unittest.skipIf(os.name == "nt", "a carriage return cannot be in a file name on Windows")
    def test_plan_works_for_a_file_name_with_a_carriage_return(self):
        rel = "src/a\rb.py"
        self.write(rel, "y = 2\n")
        p = self.successful_plan()
        self.assertEqual(p["files"], [rel])
        self.assertIn(b"+y = 2", (self.root / p["diff_file"]).read_bytes())

    def test_diff_command_gives_the_diff_file_for_a_renamed_file(self):
        content = "".join("line_%d = %d\n" % (n, n) for n in range(20))
        self.write("src/old_name.py", content)
        self.commit()
        (self.root / "src/old_name.py").unlink()
        self.write("src/new_name.py", content)
        p = self.successful_plan()
        self.assertEqual(sorted(p["files"]), ["src/new_name.py", "src/old_name.py"])
        self.assertEqual(self.command_output(p["diff_command"]), (self.root / p["diff_file"]).read_bytes())

    # --- A plan that fails leaves nothing to record a review on
    @unittest.skipIf(os.name == "nt", "the fake git is a script with a shebang")
    def test_a_review_cannot_be_recorded_after_a_plan_that_failed(self):
        self.write("src/a.py", "a = 1\n")
        self.write("src/b.py", "b = 1\n")
        r = self.plan_with_patched_git(
            "p = subprocess.run([real, *args], capture_output=True)\n"
            "parts = (b'\\n' + p.stdout).split(b'\\ndiff --git ')\n"
            "sys.stdout.buffer.write(b''.join(b'diff --git ' + s + b'\\n' for s in parts[1:] if b'src/b.py' not in s))\n"
            "sys.exit(p.returncode)\n")
        self.assertNotEqual(r.returncode, 0, r.stdout)
        fp = json.loads(self.gate("status").stdout)["fingerprint"]
        r = self.gate("record-review", fp, "--reviewers", "2", "--open", "0")
        self.assertNotEqual(r.returncode, 0, "a review was recorded for a diff nobody got: " + r.stdout)

    # --- A git command that fails is not "nothing", in the fingerprint and in the secret scan
    def failing_git(self, condition):
        """A PATH whose `git` fails when `condition` (Python, over `args`) holds, and the mark it leaves when it does."""
        shim = self.dir / "shim/git"
        shim.parent.mkdir()
        mark = self.dir / "shim-ran"
        shim.write_text(
            "#!%s\nimport os, sys\nreal, args = %r, sys.argv[1:]\n"
            "if not (%s):\n    os.execv(real, [real, *args])\n"
            "open(%r, 'w').close()\nsys.exit('fatal: made to fail')\n"
            % (sys.executable, shutil.which("git"), condition, str(mark)))
        shim.chmod(0o755)
        return str(shim.parent) + os.pathsep + os.environ["PATH"], mark

    @unittest.skipIf(os.name == "nt", "the fake git is a script with a shebang")
    def test_plan_fails_when_git_cannot_hash_the_changes(self):
        self.write("src/app.py", "x = 2\n")
        path, mark = self.failing_git("'hash-object' in args")
        with mock.patch.dict(os.environ, PATH=path):
            r = self.plan_result()
        self.assertTrue(mark.exists(), "the patched git never failed: %s" % r.stderr)
        self.assertNotIn("No code changes to review", r.stdout)
        self.assertNotEqual(r.returncode, 0, r.stdout)

    @unittest.skipIf(os.name == "nt", "the fake git is a script with a shebang")
    def test_snapshot_is_an_error_when_git_cannot_hash_the_changes(self):
        self.write("src/app.py", "x = 2\n")
        gate = self.load_gate()
        path, mark = self.failing_git("'hash-object' in args")
        with mock.patch.dict(os.environ, PATH=path):
            with self.assertRaises(RuntimeError):
                gate.snapshot(self.root, "HEAD")
        self.assertTrue(mark.exists())

    def assert_secret_scan_is_an_error(self, condition):
        """A secret in a file git does not diff as text: only the listings of git say that it is there."""
        self.write(".gitattributes", "*.dat -diff\n")
        self.commit()
        self.write("data/x.dat", AWS_LINE + "\n")
        self.commit()
        gate = self.load_gate()
        self.assertEqual(gate.scan_diff(self.root, "HEAD~1", "HEAD"), [("data/x.dat", 1, "AWS access key")])
        path, mark = self.failing_git(condition)
        with mock.patch.dict(os.environ, PATH=path):
            with self.assertRaises(RuntimeError):
                gate.scan_diff(self.root, "HEAD~1", "HEAD")
        self.assertTrue(mark.exists())

    @unittest.skipIf(os.name == "nt", "the fake git is a script with a shebang")
    def test_secret_scan_is_an_error_when_git_cannot_count_the_lines(self):
        self.assert_secret_scan_is_an_error("'diff-tree' in args and '--numstat' in args")

    @unittest.skipIf(os.name == "nt", "the fake git is a script with a shebang")
    def test_secret_scan_is_an_error_when_git_cannot_list_the_tree(self):
        self.assert_secret_scan_is_an_error("'ls-tree' in args")

    # --- A listed file reaches the reviewers with its content
    def assert_reviewers_get_the_content_despite(self, attributes_file):
        self.write(attributes_file, "*.py -diff\n")
        if not attributes_file.startswith(".git/"):
            self.commit()
        self.write("src/a.py", "a = 1\nb = 2\nc = 3\n")
        p = self.successful_plan()
        self.assertEqual(p["files"], ["src/a.py"])
        with self.subTest("the diff file holds the added line"):
            self.assertIn(b"+a = 1", (self.root / p["diff_file"]).read_bytes())
        with self.subTest("the added lines are counted"):
            self.assertEqual(p["lines"], 3)
        with self.subTest("the diff command shows the same bytes as the diff file, with the added line"):
            shown = self.command_output(p["diff_command"])
            self.assertIn(b"+a = 1", shown)
            self.assertEqual(shown, (self.root / p["diff_file"]).read_bytes())

    def test_local_git_attributes_do_not_hide_content_from_the_reviewers(self):
        self.assert_reviewers_get_the_content_despite(".git/info/attributes")

    def test_committed_git_attributes_do_not_hide_content_from_the_reviewers(self):
        self.assert_reviewers_get_the_content_despite(".gitattributes")

    # --- A file that cannot be read is not "nothing hidden"
    def test_whether_a_file_is_hidden_is_an_error_when_neither_tree_can_be_read(self):
        gate = self.load_gate()
        with self.assertRaises(RuntimeError):
            gate.text_hidden(self.root, "1" * 40, "2" * 40, "src/app.py")

    def test_a_deleted_text_file_is_still_read_from_the_old_tree(self):
        (self.root / "src/app.py").unlink()
        self.commit()
        gate = self.load_gate()
        self.assertIs(gate.text_hidden(self.root, "HEAD~1", "HEAD", "src/app.py"), True)

    # --- A signal that arrives while the check fails to start
    @unittest.skipIf(os.name == "nt", "POSIX signals")
    def test_a_signal_caught_while_the_check_fails_to_start_still_ends_the_gate(self):
        driver = (
            "import os, signal, sys\n"
            "from pathlib import Path\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import gate\n"
            "def popen(args, *a, **k):\n"
            "    os.kill(os.getpid(), signal.SIGTERM)\n"
            "    raise OSError('made to fail')\n"
            "gate.subprocess.Popen = popen\n"
            "print('run_check returned', gate.run_check(Path(sys.argv[2])))\n")
        r = subprocess.run([sys.executable, "-B", "-c", driver, str(self.root / ".claude/hooks"), str(self.root)],
                           capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 128 + signal.SIGTERM, "the signal was dropped: " + r.stdout + r.stderr[-600:])


class ConfigTest(unittest.TestCase):
    """The names used in the instructions must exist, or delegation fails silently."""

    def test_agents_and_skills_exist(self):
        agents = {p.stem for p in (REPO / ".claude/agents").glob("*.md")}
        skills = {p.parent.name for p in (REPO / ".claude/skills").glob("*/SKILL.md")}
        for p in (REPO / ".claude/agents").glob("*.md"):
            text = p.read_text()
            self.assertRegex(text, r"(?m)^name: %s$" % p.stem)
            for s in re.findall(r"(?m)^  - ([\w-]+)$", text.split("---")[1]):
                self.assertIn(s, skills)
        table = re.findall(r"(?m)^\| `([\w-]+)` \|", (REPO / "CLAUDE.md").read_text())
        self.assertEqual(set(table), agents)
        for name in ("bugfix", "quality-gate"):  # project-setup is run once, and a project may then delete it
            self.assertIn(name, skills)

    def test_settings_and_size(self):
        json.loads((REPO / ".claude/settings.json").read_text())
        self.assertLess(len((REPO / "CLAUDE.md").read_text().splitlines()), 200)


if __name__ == "__main__":
    unittest.main()
