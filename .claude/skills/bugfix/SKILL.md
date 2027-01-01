---
name: bugfix
description: Diagnose and fix a bug with specialised subagents, from root cause to failing test, fix and verification. Use when the user reports a bug, error, stack trace, crash, regression, flaky or failing test, or says that something does not work, even if they do not ask for a process.
argument-hint: "[bug description, stack trace or issue URL]"
---
# Bug fix

Bug: $ARGUMENTS

You coordinate; the subagents do the work. Run the steps without asking between them. Reports go in `.specify/bugs/<slug>/`, in Spec Kit's format. Choose a slug of 2 to 4 words that is not already in use.

**Shortcut.** If the cause is visible in the message and the fix is a line or two (a typo, a missing import), fix it yourself, add a regression test if behaviour changed, and let the Stop hook verify it.

1. **Diagnose.** Give `bug-investigator` the slug, the report verbatim, and what is known about the environment. Do not add your own theory as if it were a fact.
   - For an intermittent bug, or one with several plausible causes in different areas, start two or three investigators in parallel, each with its own slug suffix and its own hypothesis to **disprove**, then compare the evidence.
   - A vulnerability: tell the investigator to describe who can exploit it and what they obtain. Keep the steps of the attack in the report, not in commit messages or public issues.
   - Not a bug: tell the user why, and stop.
   - Not reproduced or low confidence: add logging or ask the user for the missing fact. Do not fix a guess.

2. **Reproduce as a test.** Give `test-writer` the slug and the "Test to write" section. The test must fail for the diagnosed reason. If it passes, go back to step 1 with that evidence.
   If the bug cannot be tested automatically, say why in the report and name the manual check that replaces the test.

3. **Fix.** Give `bug-fixer` the slug, the test command and the failure. If it gives up, go back to step 1 with its evidence. After two diagnoses that turned out wrong, stop and tell the user what is known.

4. **Verify.** Have `test-runner` run the new test and then `scripts/check`. Write `.specify/bugs/<slug>/test.md` with the commands, the result before and after the fix, and a verdict: `verified`, `partial` or `not-run`. Claim `verified` only if the reproduction was run and now passes.

5. **Review.** Use the `quality-gate` skill with the path of the assessment.

6. **Learn.** If the mistake could be repeated here, add one line to `.claude/review-context.md`. If the investigator listed similar places at risk, tell the user: fix them only if they share the same cause and the fix is as small.

Report: the cause in one sentence, the fix, the test that now protects it, what was verified, what remains open.
