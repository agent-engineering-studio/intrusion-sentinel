# Tasks: Lab test report

**Input**: Design documents from `/specs/002-lab-test-report/`

**Prerequisites**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md), [data-model.md](data-model.md),
[contracts/](contracts/), [quickstart.md](quickstart.md)

**Tests**: included. The plan asks for tests first: write them, see them fail, then write the code.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: can run in parallel (different files, no unfinished dependency)
- **[Story]**: the user story of the specification it serves

Short names used below: `Core` = `src/IntrusionSentinel.Core`, `Server` = `src/IntrusionSentinel.Server`,
`Tests` = `tests/IntrusionSentinel.Core.Tests`.

---

## Phase 1: Setup

- [X] T001 Run `dotnet test IntrusionSentinel.slnx` before any change and note the number of tests that pass
- [X] T002 [P] Create `lab/attacker/expectations.json` from the table in contracts/expectations.md, with the shape of
  `ScenarioExpectation` and `TestExpectation` in data-model.md, for all 24 scenarios
- [X] T003 [P] Add the volume `lab-runs` to `lab/docker-compose.yml`: `/lab/runs` read-write in `attacker`, `/var/lib/lab-runs:ro` in
  `server`. No new network or port. Check with `lab/isolation-check.sh --static`

---

## Phase 2: Foundational (blocks every story)

**Purpose**: the facts reach `lab-01`, are checked there, and nothing exists on a host without the marker.

### The attacker writes the record

- [X] T004 [P] Write failing tests in `lab/attacker/test_recorder.py` for contracts/run-record.md: the exact fields of `start` and `end`,
  the run id, the file's SHA-256, one step per chained scenario with the same run id, the limits of whole runs, lines and size, nothing written for
  an external target, a write error that does not stop the scenario, and no path, body, account or password in any line
- [X] T005 Create `lab/attacker/recorder.py` with the standard library only (depends on T002, T004)
- [X] T006 In `lab/attacker/scenarios.py`, count accepted, refused and unanswered attempts in `ssh_try`, `http_get`, `http_post`,
  `_tunnel` and `flood` (whose requests run in other threads), and make `Runner._run` and each step of `full_night` call the recorder.
  No attack, payload, source or target changes (depends on T005)
- [X] T007 Copy `recorder.py` and `expectations.json` in `lab/attacker/Dockerfile`; copy `lab/attacker/expectations.json` to
  `/etc/intrusion-sentinel/lab-tests.json` in the `lab` target only of `deploy/docker/Dockerfile` (depends on T002, T005)
- [X] T008 Run `python3 -m unittest discover -s lab/attacker -p 'test_*.py'` in `.github/workflows/ci.yml` (depends on T004)

### The toolkit reads it

- [X] T009 [P] Write failing tests in `Tests/LabTests/LabExpectationsTests.cs`: the real file is valid; its ids equal those in
  `lab/attacker/scenarios.py`; every attack type, finding and guardian it names exists in the toolkit; a damaged file gives none;
  no attack type named in a scenario's `expect` sentence is absent from its tests
- [X] T010 [P] Write failing tests in `Tests/LabTests/RunRecordTests.cs`: one for each reason a line is rejected in data-model.md
  (`RunStep`), a step for another version of the expectations and a cut first step (counted apart), the limits of size and lines, a missing and an empty file, and lines with instructions or payloads inserted, whose
  text never comes back
- [X] T011 Create `Core/LabTests/LabExpectations.cs`: pure reader. Fields as defined in data-model.md:
  `ScenarioExpectation.scenario`, `ScenarioExpectation.nothingToDetect`, `ScenarioExpectation.steps`, `TestExpectation.id`, `TestExpectation.sources`,
  `TestExpectation.blockExpected`, `TestExpectation.launched`, `TestExpectation.signal`,
  `TestExpectation.needs`, `TestExpectation.blockers`, `TestExpectation.count`, `TestExpectation.requires`, `TestExpectation.findings`
  (depends on T002, T009)
- [X] T012 Create `Core/LabTests/RunRecord.cs`: pure reader that returns the steps and the number of rejected lines. Fields as defined in
  data-model.md: `RunStep.runId`, `RunStep.step`, `RunStep.scenario`, `RunStep.startedAt`, `RunStep.endedAt`, `RunStep.result`,
  `RunStep.observed` (depends on T010, T011)

### The gate

- [X] T013 Write failing tests in `Tests/LabTests/LabRegistrationTests.cs`: with a valid marker in `logs` mode the service and the tool
  are registered, read from the service collection as the MCP server does (`McpServerTool`); with no marker, a damaged one, or in `simulated` or `collector` mode, neither is
- [X] T014 Create `Server/LabTests/LabRegistration.cs`, with the paths of the record, the expectations and the state as options, and
  call it from `Server/Program.cs`. Without the marker it registers nothing and opens no file of the feature. Add an empty
  `Server/LabTests/LabTestService.cs` and `Server/Tools/LabTools.cs` for it to register (depends on T013)

**Checkpoint**: a run in the lab leaves a valid record that `lab-01` can read and not write.

---

## Phase 3: User Story 1 - Know what the defences saw and stopped (Priority: P1) 🎯 MVP

**Goal**: one outcome for each test, with the attacks launched and seen, read by an agent over MCP.

**Independent Test**: run `ssh-fast` and `web-exploit`, read the report, and compare both outcomes with the monitoring page.

### Tests for User Story 1

- [X] T015 [P] [US1] Write failing tests in `Tests/LabTests/TestJudgeTests.cs`: one for each row of "How the outcome is chosen" in
  data-model.md, in its order. Include: a block after a login (`blockTooLate`); a dropped scan packet that does not block a later
  password attack; a WAF alert in detection mode; a CrowdSec decision with the bouncer off; Falco stopped during `inside`; SSH
  passwords switched off; a ban before the login of `intrusion`; an unreadable sshd log during `inside`; a signal that another run
  explains (`port-scan` beside `vpn-scan`, same source); a VPN finding already open; the attacker and the server that disagree; the same input twice
- [X] T016 [P] [US1] Write failing tests in `Tests/LabTests/AttackCounterTests.cs` for research R6: six launched and four seen; the same
  request seen by nginx and ModSecurity counted once; one seen by ModSecurity only added; two equal requests counted twice; a ban
  in the middle and more seen than launched, both not comparable
- [X] T017 [P] [US1] Write failing tests in `Tests/LabTests/GuardianHistoryTests.cs` for research R3: a one-second run between two samples,
  a guardian that stops inside the period, samples more than 45 seconds away, no sample, a restart of the service
- [X] T018 [P] [US1] Write failing tests in `Tests/LabTests/LabTestStoreTests.cs`: results survive a restart, 100 runs kept, a damaged file
  moved aside, a judged run never judged again
- [X] T019 [P] [US1] Write failing tests in `Tests/LabTests/LabToolsTests.cs` for contracts/mcp-tool.md: `ReadOnly`, a key with the role
  `query`, `runId` and `top`, an unknown `runId` whose text is not repeated, the states, the totals, every `record.status`, the note
  about the lab, and no text from the logs in the answer

### Implementation for User Story 1

- [X] T020 [P] [US1] Create `Core/LabTests/GuardianHistory.cs`: samples kept as intervals for 24 hours and the state during a period.
  Fields as defined in data-model.md: `GuardianSample.time`, `GuardianSample.guardians`, `GuardianSample.sshPasswords`
  (depends on T017)
- [X] T021 [P] [US1] Create `Core/LabTests/AttackCounter.cs` for the ways to count of research R6. Fields as defined in
  data-model.md: `TestExpectation.count`, `TestResult.seen`, `TestResult.countComparable` (depends on T011, T016)
- [X] T022 [US1] Create `Core/LabTests/TestJudge.cs`: detection from the report of the source over the test's period, block, success,
  overlaps between runs and steps, "nothing to detect" with its unexpected signals. Fields as defined in data-model.md:
  `TestResult.outcome`, `TestResult.reason`, `TestResult.reported`, `TestResult.blockedBy`, `TestResult.blockedAt`,
  `TestResult.succeededAt`, `TestResult.blockTooLate`, `TestResult.launched`, `TestResult.partial`, `TestResult.disagreement`,
  `TestResult.gapGuardian`, `TestResult.gapState`,
  `TestResult.actor` (depends on T012, T015, T020, T021)
- [X] T023 [US1] Create `Server/LabTests/LabTestStore.cs`: `lab-tests.json` in the toolkit's state folder, written as `ProposalStore`
  does (depends on T018, T022)
- [X] T024 [US1] Complete `Server/LabTests/LabTestService.cs`: every 10 seconds sample `IHostInspector`, read the record, judge the runs
  that ended 75 seconds ago or that have no end after 15 minutes, and save. An error is logged once per streak, without the
  record's text, and never stops the toolkit (depends on T014, T023)
- [X] T025 [US1] Create `Core/LabTests/LabReport.cs` and complete `intrusion_lab_report` in `Server/Tools/LabTools.cs`, with the
  description that contracts/mcp-tool.md asks for (depends on T019, T024)

**Checkpoint**: the report can be read on `lab-01` and says what was missed or not blocked.

---

## Phase 4: User Story 4 - A real server is never judged by a lab report (Priority: P1)

**Goal**: a host without the marker offers no report, whatever files it holds.

**Independent Test**: start the server with a valid record and no marker: the tool is not listed and a call to it fails.

- [X] T026 [US4] Write tests in `Tests/LabTests/LabGateTests.cs` on the registered `McpServerTool` services, which are what the MCP server lists: without the marker
  `intrusion_lab_report` is absent and a call by name returns nothing from a valid or forged record; the other tools are unchanged
- [X] T027 [US4] Write tests in `Tests/LabTests/LabGateTests.cs` and correct what they find: neither `deploy/linux/install.sh`,
  `deploy/package.sh` nor the `server` target of `deploy/docker/Dockerfile` installs the marker, the expectations or the volume

**Checkpoint**: user stories 1 and 4 together are the first version that can be delivered.

---

## Phase 5: User Story 2 - From a gap to advice the administrator can decide (Priority: P2)

**Goal**: a gap that the configuration can close names its finding and its fix. A gap in the rules names neither.

**Independent Test**: `web-exploit` with the web firewall in detection links `waf-detection-only` and `waf-enable-blocking`, and
nothing on the server has changed.

- [X] T028 [US2] Write failing tests in `Tests/LabTests/GapAdvisorTests.cs` for "Finding and fix" in data-model.md: the first open
  finding wins; a closed finding is not named; a guardian stopped, unreadable and missing; a finding with no fix in the catalogue; no
  block expected; `missed-rule-gap` with neither; no proposal or action created by a judgement or a reading
- [X] T029 [US2] Create `Core/LabTests/GapAdvisor.cs` with `PostureFinding` and `FixCatalog`. Fields as defined in data-model.md:
  `TestResult.finding`, `TestResult.fix` (depends on T022, T028)
- [X] T030 [US2] In `Server/LabTests/LabTestService.cs`, read the posture when a run is judged and save both ids with the result; show them
  in `Core/LabTests/LabReport.cs` (depends on T025, T029)

**Checkpoint**: an agent can explain each gap and who should act.

---

## Phase 6: User Story 3 - Prove that a change helped (Priority: P3)

**Goal**: each test says how it changed since the previous run of the same scenario.

**Independent Test**: run a scenario, change the protection, run it again: the report shows both outcomes and `improved`.

- [X] T031 [US3] Write failing tests in `Tests/LabTests/RunComparerTests.cs` for "Comparison" in data-model.md: improved, unchanged, worse,
  first run, not comparable, an `inconclusive` run between two judged ones, the same outcome with more or fewer attacks seen, `attack-did-not-take-place` after an attack that took
  place, a step of `full-night` compared with the same scenario run alone
- [X] T032 [US3] Create `Core/LabTests/RunComparer.cs` and show `comparedWith`, `previousOutcome` and `change` in `Core/LabTests/LabReport.cs`
  (depends on T025, T031)

**Checkpoint**: every user story works.

---

## Phase 7: Lab check, documents and review

- [X] T033 Create `tests/smoke/lab-report.sh` and the target `lab-check-report` in `Makefile`, for the seven steps of quickstart.md. It
  touches `lab-01` only, never prints a key, and starts Falco again also after a failure (depends on T025, T030, T032)
- [ ] T034 With a person watching, run `make lab-up`, `make lab-isolation-check` and `make lab-check-report`. Then run each of the 24
  scenarios once and correct `lab/attacker/expectations.json` where the lab shows that the table is wrong, never to hide a real gap:
  list those for the person (depends on T033)
- [ ] T035 In the lab, check the points marked "to confirm" in research.md: the guardians write their logs within 75 seconds, and every
  run is judged within two minutes (depends on T033)
- [X] T036 [P] Describe the tool, the outcomes, the limits (the 5-second tolerance included) and the new files in `docs/reference.md` (depends on T034)
- [X] T037 [P] Explain how to read a report, and why to launch scenarios one at a time, in `docs/lab.md` and `lab/README.md`
  (depends on T034)
- [X] T038 [P] Add the feature to `CHANGELOG.md` and, in one line, to the lab section of `README.md` (depends on T034)
- [X] T039 Run `dotnet test IntrusionSentinel.slnx` and the attacker's tests: all pass, those of T001 included (depends on T036 to T038)
- [X] T040 Give the diff to `safety-reviewer` (`.claude/agents/safety-reviewer.md`) and correct what it finds, before the pull request (depends on T039)

---

## Dependencies & Execution Order

```text
Setup ──> Foundational ──> US1 ──┬──> US4 (tests the gate built in Foundational)
                                 ├──> US2
                                 └──> US3
                       US1 + US2 + US3 + US4 ──> lab check ──> documents ──> review
```

- US2 and US3 need the results of US1, and do not need each other. Both edit `Core/LabTests/LabReport.cs`: T030 and T032 are not done
  at the same time.
- Within a story: the tests first, seen to fail, then Core, then Server.

## Parallel Examples

- **Foundational**: T004 to T007 (Python, the attacker) and T009 to T012 (C#, the reader) are two independent lines.
- **US1**: T015 to T019 are five test files. Then T020 and T021 together.
- **US4**: none. T026 and T027 share one file.
- **After US1**: T028 and T029 (US2) beside T031 (US3).
- **Documents**: T036, T037 and T038.

## Implementation Strategy

1. **First version**: Setup, Foundational, US1 and US4. The agent can say what was missed and not blocked, and the report cannot
   appear on a real server.
2. **Then US2**, which turns a gap into advice, and **US3**, which proves that the advice worked.
3. **Stop at each checkpoint** and run all the tests. Nothing is delivered before T034: until then the expectations come only from
   reading the code.

## Phase 8: Convergence

- [X] T041 Say in `docs/reference.md` that what a guardian writes later than 75 seconds after a run is not counted per plan: Risks (partial)
- [X] T042 Describe in `data-model.md` and `docs/reference.md` that `blocked` decides a comparison when `seen` is equal per data-model: Comparison (partial)
