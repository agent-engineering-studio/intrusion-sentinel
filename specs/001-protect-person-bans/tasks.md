# Tasks: A person's ban is lifted only by a person

**Input**: Design documents from `/specs/001-protect-person-bans/`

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
- [X] T002 [P] Record CrowdSec's answers as test data in `Tests/Crowdsec/Data/`: from a throwaway container of the lab image with
  no network, `cscli alerts list --ip … --limit 0 -o json` for two bans on one address plus its network, an ended ban, an
  automatic ban, IPv6, and no ban. RFC 5737 and RFC 3849 addresses only

---

## Phase 2: Foundational (blocks every story)

**Purpose**: read the active bans, tell who decided each one, remove one ban only.

- [X] T003 [P] Write failing tests in `Tests/ActiveBansTests.cs` for reading the bans with the data of T002: ended bans left out,
  duplicates kept, unexpected or empty text = "cannot be read"
- [X] T004 Write failing tests in `Tests/ActiveBansTests.cs` for the owner of a ban and for each row of the table "Who decides an
  unblock" in data-model.md. Include: an id in the reason that the record does not confirm; an id in the middle of the
  reason; an action with an `approved` event whose approver's name starts with "agent"; an unknown origin; a network
- [X] T005 Create `Core/Actions/ActiveBans.cs`: the `ActiveBan` record, the pure reader of CrowdSec's JSON, the owner and the
  decision. Fields as defined in data-model.md: `ActiveBan.Id`, `ActiveBan.Value`, `ActiveBan.IsNetwork`, `ActiveBan.Origin`,
  `ActiveBan.ActionId`, `ActiveBan.EndsAt`, and the computed `ActiveBan.Owner`. No I/O (depends on T003, T004)
- [X] T006 [P] Write failing tests in `Tests/Crowdsec/CrowdsecTests.cs` for the verbs `covering` and `lift` of contracts/commands.md:
  arguments refused, the 20-second limit, removal by id, automatic origins only for the removal by address, history lines
- [X] T007 Add the verbs `covering` and `lift` to `deploy/linux/xrc-crowdsec`, with its help. Say in the help that `unblock` removes
  every ban that covers the address, its network's included. Then run both verbs in the lab image, in a throwaway container
  with no network: exit codes, the time limit, removal by id (depends on T006)

**Checkpoint**: the rule exists and can be tested; nothing uses it yet.

---

## Phase 3: User Story 1 - An agent cannot lift a person's ban (Priority: P1) 🎯 MVP

**Goal**: an `unblock` of an address that a person's ban covers waits for a person, whatever the web service says.

**Independent Test**: approve a network ban, ask to unblock an address in it: the ban is active and the request waits.

### Tests for User Story 1

- [X] T008 [US1] Write failing tests in `Tests/AgentActionTests.cs` for the first check: a network that contains the address, a
  packets-only ban, a request stored as `awaiting-approval` with `decidedBy: person`
- [X] T009 [US1] Write failing tests in `Tests/AgentActionTests.cs` for the executor: a request that `actions.json` calls the
  agent's starts to wait and no command removes anything; the same with a forged `target` or `decidedBy` of the ban; bans that
  cannot be read; a second run adds no event; the request does not expire after an hour
- [X] T010 [US1] Write failing tests in `Tests/AgentActionTests.cs` for the person: `approve` and `reject` of a request that waits
  from the first and from the second check; `approve` when the bans cannot be read records nothing; `approve` when no ban is
  left closes the request as `refused` with the reason; both work while the agents are switched off

### Implementation for User Story 1

- [X] T011 [US1] In `Core/Actions/AgentActions.cs`, make `ActionPolicy.Check` take who owns the covering bans instead of
  `activeBlock`, and `ActionView.Of` show "a person" for an action with an `awaiting-approval` event (depends on T005, T008)
- [X] T012 [US1] In `Server/Actions/ActionService.cs`, find the covering bans put by actions, networks included, for
  `RequestAsync` and `OptionsFor` (depends on T011)
- [X] T013 [US1] In `Server/Actions/ActionsCommand.cs`, read the active bans again for each request, never from an earlier
  answer, with `xrc-crowdsec covering`, stop
  trying in that run after one failure, and apply the executor's column of data-model.md to `unblock` (depends on T007, T011)
- [X] T014 [US1] In `Server/Actions/ActionsCommand.cs`, remove bans only with `xrc-crowdsec lift` and write the records of
  data-model.md, "Records written when bans are removed" (depends on T013)
- [X] T015 [US1] In `Server/Actions/ActionsCommand.cs`, let `approve` and `reject` accept a request that started to wait at the
  second check, and make `approve` read the bans before it records anything. One ban
  only: several bans and failures midway are T022 (depends on T014)

**Checkpoint**: the gap of the specification is closed for `unblock`.

---

## Phase 4: User Story 2 - An agent still corrects its own ban (Priority: P2)

**Goal**: an agent's own ban goes away without a person, every time.

**Independent Test**: ban, unblock, ban and unblock the same address again, with no person.

### Tests for User Story 2

- [X] T016 [US2] Write failing tests in `Tests/AgentActionTests.cs`: only agent's bans = applied alone; an automatic ban on the
  address does not make a person decide and is removed too; only a hand-made ban = refused, and the reason says a person can
  remove it; no ban = refused as today
- [X] T017 [US2] Write failing tests in `Tests/AgentActionTests.cs` for the ledger: after a finished `unblock` a new request is
  created; the same `requestId` returns the old one; a waiting one is returned, not duplicated

### Implementation for User Story 2

- [X] T018 [US2] In `Core/Actions/ActionLedger.cs` (and `ActionStatuses` in `Core/Actions/AgentActions.cs`), treat an applied
  `unblock` as closed; bans keep today's behaviour (depends on T017)
- [X] T019 [US2] In `Server/Actions/ActionsCommand.cs` and `Core/Actions/AgentActions.cs`, complete the refusal texts of
  contracts/agent-interfaces.md (depends on T015, T016)

**Checkpoint**: stories 1 and 2 work together.

---

## Phase 5: User Story 3 - Two bans on the same address (Priority: P2)

**Goal**: one decision for the whole request, and no removal touches a ban it does not name.

**Independent Test**: with an agent's and a person's ban active, ask to unblock; then undo only the agent's ban.

### Tests for User Story 3

- [X] T020 [US3] Write failing tests in `Tests/AgentActionTests.cs`: agent's ban plus a person's network ban, and plus a hand-made
  ban, wait; `approve` removes them all and names each one; `reject` removes none; a removal that fails midway writes `undone`
  for what was removed and `failed` for the request
- [X] T021 [US3] Write failing tests in `Tests/AgentActionTests.cs`: `undo` and `off --undo-all` remove by id and leave a person's
  ban on the address and on its network; `off --undo-all` follows the executor's record, not `actions.json`; `undo` of a ban
  already gone is recorded as today; `undo` when the bans cannot be read removes and records nothing

### Implementation for User Story 3

- [X] T022 [US3] In `Server/Actions/ActionsCommand.cs`, make `approve` remove every agent's and person's ban that covers the address,
  with the detail that names each one, and handle a failure midway (depends on T015, T020)
- [X] T023 [US3] In `Server/Actions/ActionsCommand.cs`, move `undo` and `off --undo-all` to removal by id (depends on T014, T021)

**Checkpoint**: no command of `xrc-actions` can lift a ban it does not name.

---

## Phase 6: User Story 4 - Everyone sees who decides, and why (Priority: P3)

**Goal**: the same answer in MCP, REST, A2A, the page and the server's command.

**Independent Test**: compare every row of contracts/agent-interfaces.md for an agent's and for a person's ban.

### Tests for User Story 4

- [X] T024 [US4] Write failing tests in `Tests/AgentActionTests.cs` for the options of an investigation (reason present,
  finished unblock not shown as existing), the text of `status` in contracts/commands.md, and no "acted alone" notice for a
  request a person approved
- [X] T025 [P] [US4] Write failing tests in `Tests/A2aTests.cs`: `input-required`,
  `metadata.decidedBy`, also after the second check

### Implementation for User Story 4

- [X] T026 [US4] In `Server/Actions/ActionService.cs`, give the reason in the unblock option and link only a request still open
  (depends on T012, T024)
- [X] T027 [US4] In `Server/Actions/ActionsCommand.cs`, print in `status` why a person decides and the bans an approval would
  remove (depends on T022, T024)
- [X] T028 [P] [US4] In `deploy/linux/xrc-actions`, make `approve` show the whole entry before asking, whatever its length, and
  update the help
- [X] T029 [P] [US4] In `Server/Tools/IntrusionTools.cs`, update the description of `intrusion_act`
- [X] T030 [P] [US4] In `Server/A2a/A2aHandler.cs`, update the description of the `act` skill and the text of cancel (depends on T025)
- [X] T031 [P] [US4] In `Server/wwwroot/index.html`, show the reason next to "a person decides", in Italian and English, escaped

**Checkpoint**: all the stories work.

---

## Phase 7: Polish & cross-cutting

- [X] T032 Write tests in `Tests/AgentActionTests.cs` for the upgrade: `actions.json` and `decisions.jsonl` of version 0.9.5 with
  active bans and an unblock not yet applied; and the new program with an old `xrc-crowdsec` (the request waits)
- [X] T033 Write `tests/smoke/lab-bans.sh`, the seven checks of quickstart.md, on `lab-01` only: the key never printed nor on a
  command line, bans removed by id and CrowdSec started again also after a failure. `approve` asks
  for a confirmation: answer it from the script
- [X] T034 Add the target `lab-check-bans` to `Makefile` (depends on T033)
- [X] T035 Update the lab with `make lab-up` and run `make lab-check-bans`; correct what fails. Ask the person first: another
  session may be using the lab (depends on T034 and on all the stories)
- [X] T036 [P] Update `README.md`: what an agent may do alone, and the ban check in the part about the lab (depends on T035)
- [X] T037 [P] Update the attack test's guides, `docs/lab.md` and `lab/README.md`: how to run `make lab-check-bans`, which
  attackers it uses, how to read the result (depends on T035)
- [X] T038 [P] Update `docs/reference.md`: the actions table, the commands, `xrc-crowdsec`, `intrusion_act`, A2A (depends on T035)
- [X] T039 [P] Update `docs/connect-claude.md` and `RESPONSIBLE_USE.md` (depends on T035)
- [X] T040 [P] Update `CLAUDE.md` (depends on T035). Principle I of the constitution changes in its own pull request, before this
  one is merged
- [X] T041 Add the change to `CHANGELOG.md` under Unreleased: the rule, the network ban that an unblock no longer lifts, the
  second unblock that now works (depends on T035)
- [X] T042 Run the whole test suite and compare it with T001
- [X] T043 Give the diff to the `safety-reviewer` agent, correct the real problems, and run the tests again (depends on T042)

---

## Dependencies & Execution Order

```text
Setup ─> Foundational ─> US1 ─┬─> US2 ─┬─> US4 ─> Lab check ─> Documents ─> Review
                              └─> US3 ─┘
```

- **US1** needs the foundation. **US2** and **US3** build on US1's removal by id (T014). **US4** shows what the others decide.
- `ActionsCommand.cs` and `AgentActionTests.cs` are touched by several stories: tasks on the same file run one after the other.
- Do not release US1 without US3: until T023, a person's `undo` of an agent's ban can still lift the network's ban.

### Parallel examples

- **Foundation**: T003 and T004 with T006; then T005 with T007
- **US1**: T012 with T013, after T011
- **US2** and **US3**: none, their tasks share the same files
- **US4**: T028, T029, T030 and T031 together
- **Documents**: T036 to T040 together

## Implementation Strategy

1. **MVP**: phases 1 to 3. It closes the gap for `unblock` and can be shown on its own.
2. **To release**: add US2 and US3, which complete the protection, then US4.
3. **Last**: the lab check, then the documents, so that they describe what was seen working.

Commit after each phase, with the tests green.

**As done**: the tests of the web service, the executor, A2A and the upgrade are together in `Tests/UnblockTests.cs`, with a small
CrowdSec in memory, not in `Tests/AgentActionTests.cs` and `Tests/A2aTests.cs`. The documents were written before the lab run (T035) and corrected after it.
