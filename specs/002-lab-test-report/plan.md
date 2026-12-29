# Implementation Plan: Lab test report

**Branch**: `feat/lab-test-report` | **Date**: 2026-12-27 | **Spec**: [spec.md](./spec.md)

## Summary

The attacker appends facts about each run to a file in a Docker volume that `lab-01` mounts read-only. One expectations file,
copied into both images, says what each scenario should cause. On `lab-01`, a background service samples the guardians' state,
judges each finished run once with pure functions in Core, and keeps the results. A new read-only MCP tool,
`intrusion_lab_report`, returns them. The service and the tool are registered only when the lab marker is present.

## Technical Context

**Language/Version**: C# on .NET 10; Python 3 (standard library) for the attacker

**Primary Dependencies**: none new

**Storage**: `runs.jsonl` (written by the attacker, volume `lab-runs`); `lab-tests.json` in the toolkit's state folder (volume
`lab-state`); `expectations.json`, part of the images

**Testing**: xUnit for Core and Server; `python3 -m unittest` for the attacker's recorder; a check in the Docker lab

**Target Platform**: the Docker lab only. The code ships in the common binary and stays off without the marker

**Project Type**: web service (MCP) plus the lab's attacker

**Performance Goals**: a run judged within two minutes of its end; guardians sampled every 10 seconds

**Constraints**: the record is untrusted, at most 1 MiB and 2,000 lines read; no new port, endpoint, key or role

**Scale/Scope**: 24 scenarios, 100 judged runs kept, about 12 new source files

## Constitution Check

*Checked before research and again after the design: it passes.*

| Principle | Result |
|---|---|
| I. Controlled paths | Pass. The one new tool is `ReadOnly = true`. The toolkit writes only its own state |
| II. Logs are untrusted | Pass. The record is checked against fixed lists. The report carries identifiers and counts, no log text |
| III. A test for every detection | No detection changes. Judgement tests use RFC 5737 addresses and real log lines already in the tests |
| IV. Defensive and lab-only | Pass. No new attack, payload or target. External runs are not recorded |
| V. The core stays pure | Pass. Parsing, judging and comparing are pure, in Core. Files and timers are in Server |
| VI. Documentation follows behaviour | Pass. `docs/reference.md`, `docs/lab.md`, `lab/README.md` and `CHANGELOG.md` in the same pull request |

## Project Structure

### Documentation (this feature)

```text
specs/002-lab-test-report/
├── spec.md
├── plan.md
├── research.md
├── data-model.md
├── quickstart.md
├── contracts/
│   ├── run-record.md
│   ├── expectations.md
│   └── mcp-tool.md
├── checklists/requirements.md
└── tasks.md             # created by /speckit-tasks
```

### Source Code (repository root)

```text
lab/attacker/
├── expectations.json        # new: what each scenario should cause; the only copy
├── recorder.py              # new: writes runs.jsonl
├── test_recorder.py         # new
├── scenarios.py             # counts the observed results; the runner calls the recorder, also for each step of the full night
└── Dockerfile               # copies the two new files
lab/docker-compose.yml       # volume lab-runs: read-write for the attacker, read-only for lab-01
deploy/docker/Dockerfile     # target lab only: copies expectations.json
src/IntrusionSentinel.Core/LabTests/
├── LabExpectations.cs       # new: reads and checks the expectations
├── RunRecord.cs             # new: reads and checks the record
├── TestJudge.cs             # new: the outcome of a test
├── GuardianHistory.cs       # new: the guardians' state during a period
├── GapAdvisor.cs            # new: the finding and the fix of a gap
├── AttackCounter.cs         # new: attacks seen, each counted once
├── RunComparer.cs           # new: improved, unchanged, worse
└── LabReport.cs             # new: the answer
src/IntrusionSentinel.Server/
├── LabTests/LabTestService.cs   # new: samples, judges, keeps
├── LabTests/LabTestStore.cs     # new: lab-tests.json
├── LabTests/LabRegistration.cs  # new: the gate on the marker
├── Tools/LabTools.cs            # new: intrusion_lab_report
└── Program.cs                   # registers the three only with the marker
tests/IntrusionSentinel.Core.Tests/LabTests/   # new
tests/smoke/lab-report.sh    # new: the lab check
Makefile                     # target lab-check-report
.github/workflows/ci.yml     # runs the attacker's tests
```

**Structure Decision**: the existing projects. A separate tool class makes "not offered" real: without the marker it is never
registered.

## Order of work

1. **Expectations and record** (Core parsers, `recorder.py`, compose). Tests first.
2. **Judgement** in Core: the five outcomes, the count, "nothing to detect" (user story 1).
3. **Service, store and tool**, behind the marker (user stories 1 and 4). The first usable version.
4. **Links to findings and fixes** (user story 2).
5. **Comparison** (user story 3).
6. **Lab check**, run on the lab, then the documents.
7. **Review** by `safety-reviewer`, then the pull request.

## Risks

| Risk | Answer |
|---|---|
| An expectation is wrong, so the report blames a rule that works | Each scenario is run in the lab once, and its expectation confirmed, before the feature is delivered |
| Expectations and scenarios drift apart | A test compares the ids in `scenarios.py` with those in `expectations.json`; the record carries the expectations' version |
| A guardian writes its log late | Judgement waits 75 seconds after the end. What arrives later is not counted, and the reference says so |
| Many scenarios launched at once ban shared sources | Such tests are `inconclusive`, with the reason. The guide advises to run them one at a time |
| The service restarts during a run | No sample for that period: an unseen attack is `inconclusive`, never a rule gap |

## Complexity Tracking

No violation to justify.
