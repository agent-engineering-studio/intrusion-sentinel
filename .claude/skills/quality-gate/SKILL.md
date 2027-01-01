---
name: quality-gate
description: Verify and review the current code changes with parallel subagents. Use when code has been written or changed and is about to be reported as done, when the Stop hook asks for a review, or when the user asks to review or check the changes.
argument-hint: "[path of the spec or bug report]"
---
# Quality gate

Several independent reviewers, each on a different model, then one aggregator that checks their findings against the code.

1. **Checks.** Have `test-runner` run `scripts/check`. Exit 3 means nothing ran: configure `scripts/check` first. On a failure with an obvious cause in your own change, fix it; otherwise use the `bugfix` skill. Go on only when it passes.

2. **Plan.** Run `python3 .claude/hooks/gate.py plan`. It prints the fingerprint, the tier, the diff command, the same diff in a file (`diff_file`), whether a security review is needed, and the reviewers of this project's own domain that the changed files call for (`domain`). If the fingerprint is null, stop: there is nothing to review. If `follow_up_of` is set, the diff holds only what changed since the last review.

3. **Review.** Start all the reviewers of the tier in one message, so that they run in parallel. Each is a `code-reviewer` with its `model` parameter set:

   | Tier | Reviewers |
   |---|---|
   | lite | opus, sonnet |
   | balanced | opus, sonnet, haiku |
   | max | opus, opus, sonnet, sonnet, fable (or opus if fable is not available) |

   If the plan says `"security": true`, start one `security-reviewer` in the same message. It is added to the reviewers of the tier and does not count as one of them. The same for each agent named in `"domain"`: a reviewer of the project's own field (`DOMAIN_REVIEWERS` in `gate.py`), with the model its own file sets.

   Give every reviewer the same prompt: the diff command, the path of the diff file (`diff_file`: the same diff, for a reviewer that has no shell), the list of changed files, one sentence on the purpose of the change, and the path of the spec or bug report if there is one ($ARGUMENTS). Leave out your own opinion of the code and any doubts: they would make the reviews less independent. For a follow-up, add the findings that the change was meant to fix.

   Do not edit code while they run. If a reviewer fails, start it again: do not count it.

4. **Aggregate.** Give all the reports, unedited, to `review-aggregator`, with the same diff command.

5. **Record.** Run `python3 .claude/hooks/gate.py record-review <fingerprint> --reviewers <completed> --open <open count>`, with `--security` if the `security-reviewer` completed, and `--domain <agent>` for each domain reviewer that completed. Record the aggregator's count, not your own.

6. **Fix.** For each confirmed critical or moderate finding: `test-writer` adds a failing test when the defect can be tested, then `bug-fixer` fixes it. Then go back to step 1. After two rounds with findings still open, stop and give the user the list. If you think a confirmed finding is wrong, show the user the evidence: do not record it as closed.

   Do not fix low findings. List them.

7. **Learn.** If a confirmed finding is a mistake this project could repeat, add one line to `.claude/review-context.md`.

Report: check result (with any audit it declared as skipped), tier and models used, whether the security review and each domain review ran, what was confirmed and fixed, low findings, anything unresolved.
