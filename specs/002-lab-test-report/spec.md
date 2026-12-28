# Feature Specification: Lab test report

**Feature Branch**: `feat/lab-test-report`

**Created**: 2026-12-27

**Status**: Draft

**Input**: User description: "Lab test report: the attacker records each run as facts only (run id, scenario, source, times, expected attack type, observed result) in a file lab-01 mounts read-only; the toolkit deterministically compares it with its own logs and guardians and exposes it through a read-only MCP tool, available only on a host with the lab marker. Each result is detected-and-blocked, detected-not-blocked, missed-guardian-gap, missed-rule-gap or inconclusive, linked to a posture finding and catalogue fix when one exists, and comparable with a previous run. No payload text in the report, no new write power for the agent."

## Clarifications

### Session 2026-12-27

- Q: If a scenario launches several attacks of the same type and the toolkit sees only some, how is the test judged? → A: One outcome per attack type, with the count of attacks launched and seen; when some are missing, the test is marked as partial.
- Q: Is a test blocked when the block came after part of the attack had passed? → A: Yes, but only if the block came before the attack succeeded; if the attacker was already in, it is `detected-not-blocked`.
- Q: How is a scenario judged when the toolkit reports it as a posture finding and not as an attack type (the stolen VPN key)? →
  A: A scenario may expect an attack type or a posture finding; if the expected finding appears, the test is detected.
- Q: What does the report say when a scenario that should leave no trace raises an alert anyway? → A: It stays outside the five
  outcomes and the totals, with an "unexpected signal" note that names what was reported.
- Q: Is the report also visible to a person in the browser in this first version? → A: No, over MCP only.

## Why

The lab launches attacks, and the toolkit shows what it saw. Today a person compares the two by eye, from a sentence that
describes what each scenario should cause. Nobody can say at a glance which attacks went unseen, which were seen but not
stopped, and whether a change to the server helped. With a report that answers this, an AI agent can advise the
administrator from facts, and the same test can prove that the advice worked.

### Terms

- **Run**: one launch of a lab scenario. A scenario that chains others is one run with several steps.
- **Expected signal**: what the toolkit should report about an attack: an attack type or, when the toolkit reports it that way, a
  posture finding. The stolen VPN key expects the finding `vpn-unexpected-country`.
- **Test**: the smallest thing judged: one run or step, one source, one expected signal. A run can hold several tests.
  A campaign of many addresses is one test with a set of sources.
- **Run record**: what the attacker writes about a run. It holds facts, never a judgement.
- **Outcome**: the toolkit's judgement of a test, one of the five below.
- **Partial**: a mark on a detected test when the toolkit saw fewer attacks than were launched. It is not an outcome.
- **Guardian**: a security program of the server that the toolkit reads (the firewall, fail2ban, the web firewall, …).
- **Succeeded**: the server's own evidence shows that the attack reached its goal, such as a login granted, a command run inside
  the server or a VPN connection accepted.
- **Blocked**: during the test, and before the attack succeeded, a guardian refused the attacker's traffic or banned its source.
  Attempts that failed before the block do not matter. The site's own answers, such as "page not found" or "wrong password",
  are not a block.
- **Lab marker**: the file that only the lab's server image carries, and that says "this host is built to be attacked".

### Outcomes

| Outcome | Meaning | Who acts |
|---|---|---|
| `detected-and-blocked` | The toolkit reported the expected signal, and a guardian blocked it before it succeeded | Nobody |
| `detected-not-blocked` | The toolkit reported the expected signal, and nothing blocked it, or the block came after it had succeeded | The administrator, unless no block is expected |
| `missed-guardian-gap` | Not reported, and a guardian needed to see it was missing, stopped or unreadable | The administrator |
| `missed-rule-gap` | Not reported, although every guardian needed to see it was working | The toolkit's developers |
| `inconclusive` | The facts do not allow a judgement; the reason is given | Whoever repeats the test |

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Know what the defences saw and stopped (Priority: P1)

A person launches scenarios in the lab, then asks their AI agent how the server did. The agent reads the report and says
which attacks were seen and blocked, which were only seen, and which were missed.

**Why this priority**: this is the missing piece. Alone, it already replaces the comparison by eye.

**Independent Test**: run a scenario that gets banned and one that is only detected, read the report, and check both outcomes
against the monitoring page.

**Acceptance Scenarios**:

1. **Given** a finished run whose expected signal was reported and whose source was banned during the run, **When** the
   agent reads the report, **Then** the test is `detected-and-blocked`, with the evidence for both parts.
2. **Given** a finished run whose expected signal was reported and that nothing blocked, **When** the agent reads the
   report, **Then** the test is `detected-not-blocked`.
3. **Given** a guardian needed to see an attack is stopped, **When** that attack runs unseen, **Then** the test is
   `missed-guardian-gap` and names the guardian and its state.
4. **Given** every guardian needed is working, **When** an attack runs and its expected signal is not reported, **Then** the
   test is `missed-rule-gap`.
5. **Given** the source was already banned when the run started, **When** the agent reads the report, **Then** the test is
   `inconclusive`, with that reason.
6. **Given** a run that launched six attacks of one type, of which the toolkit saw four, **When** the agent reads the report,
   **Then** there is one test with a detected outcome, marked partial, with 6 launched and 4 seen.
7. **Given** a password attack that a guardian banned after five wrong attempts and before any login, **When** the agent reads the
   report, **Then** the test is `detected-and-blocked`.
8. **Given** an attacker who logged in and was banned afterwards, **When** the agent reads the report, **Then** the test is
   `detected-not-blocked`, and the report says that the block came too late.
9. **Given** the same record, logs and guardian states, **When** the report is produced twice, **Then** the outcomes are
   identical.

---

### User Story 2 - From a gap to advice the administrator can decide (Priority: P2)

For a gap that the server's configuration can close, the report names the posture finding and the fix in the catalogue. The
agent explains it and may propose the fix. The administrator decides on the server, as today.

**Why this priority**: it turns a result into an improvement, and keeps a gap in the toolkit's rules from being sent to an
administrator who cannot close it.

**Independent Test**: with the web firewall in detection only, run the web exploit scenario, and check that the report links
the finding `waf-detection-only` and the fix `waf-enable-blocking`, and that nothing on the server has changed.

**Acceptance Scenarios**:

1. **Given** a `detected-not-blocked` or `missed-guardian-gap` test, and an open posture finding that explains it, **When** the
   agent reads the report, **Then** the test carries that finding's id and, if the catalogue has one, the fix's id.
2. **Given** a gap with a finding but no fix in the catalogue, **When** the agent reads the report, **Then** the finding is
   linked and the report says that no catalogue fix exists.
3. **Given** a `missed-rule-gap` test, **When** the agent reads the report, **Then** it says that the gap is in the toolkit's
   rules, and links no server fix.
4. **Given** a scenario for which no block is expected, such as a campaign that stays under the ban threshold, **When** it is
   `detected-not-blocked`, **Then** the report says that this is the expected result and asks for no action.
5. **Given** any report, **When** the agent has read it, **Then** no proposal, ban or change exists that a separate,
   already existing request did not create.

---

### User Story 3 - Prove that a change helped (Priority: P3)

After the administrator applies a fix, the person repeats the scenario. The report shows the outcome before and after.

**Why this priority**: it closes the loop, but needs the first two stories to be useful.

**Independent Test**: run a scenario, change the protection, run it again, and check that the report shows the earlier
outcome, the new one, and that it improved.

**Acceptance Scenarios**:

1. **Given** two judged runs of the same scenario, **When** the agent reads the report, **Then** each test of the latest run
   shows the previous outcome and whether it is improved, unchanged, worse or not comparable.
2. **Given** a guardian that was installed after a run, **When** the earlier run is read again, **Then** its outcome is still
   the one judged at the time.
3. **Given** a first run of a scenario, **When** the agent reads the report, **Then** it says that there is no earlier run.
4. **Given** the latest run is `inconclusive`, or every earlier run is, **When** they are compared, **Then** the comparison is
   `not comparable`, except in the case below. An `inconclusive` run between two judged ones is skipped.
5. **Given** an intrusion that succeeded, and a server that now refuses the password login it needs, **When** the scenario is
   repeated, **Then** the test is `inconclusive` because the attack could not take place, and the comparison is `improved`.

---

### User Story 4 - A real server is never judged by a lab report (Priority: P1)

On a customer's server the report does not exist. A forged record there cannot make an agent advise a change.

**Why this priority**: a false report on a real server could push an administrator to weaken or break its protection.

**Independent Test**: put a valid record on a host without the lab marker, and check that the agent is offered no report and
gets no data from the record.

**Acceptance Scenarios**:

1. **Given** a host without the lab marker, **When** an agent lists what it can ask, **Then** the report is not offered.
2. **Given** that host also holds a run record, **When** an agent asks for the report anyway, **Then** it gets no content from
   the record.
3. **Given** a lab report, **When** an agent reads it, **Then** the report says that it describes the lab's test server, and
   that advice for another server needs that server's own posture check.

### Edge Cases

- **A run is still going, or ended too recently for the logs to be complete.** It is shown as pending, without an outcome.
- **The number seen cannot be compared with the number launched**, because a guardian sums up many packets in one line or a ban
  stopped the rest. The report says that the count is not comparable, and does not mark the test partial.
- **A run was interrupted or ended with an error.** Its tests are `inconclusive`, unless the expected signal was reported.
- **Two runs overlap with the same source and expected signal.** The evidence cannot be assigned to one of them, so both are
  `inconclusive`. Overlapping runs with different sources or signals are judged normally.
- **The source had already caused the same attack type before the run.** Only evidence from the run's own period counts.
- **The attacker and the server disagree** (the attacker saw no answer, the server has no sign of a block). The server's
  evidence decides, and the disagreement is shown.
- **The expected posture finding was already open before the run.** It counts only if it also follows from the run's own period.
  If the two cannot be told apart, the test is `inconclusive`, with that reason.
- **The attack could not take place**, because the server refused the login or the VPN key it needs, or a ban came before the login.
  The test is `inconclusive`, with that reason. It is not a missed attack. A test for the wrong passwords shows the ban.
- **Another attack type was reported, but not the expected one.** The test is missed, and the types reported are listed.
- **A scenario that nothing should see**, such as a knock on the VPN with an unknown key. It is listed as "nothing to detect",
  gets no outcome, and is left out of the totals. If the toolkit reports something from its source during the run, the entry
  carries the note "unexpected signal" and the types or findings reported.
- **The state of a guardian during the run is not known.** An unseen attack is `inconclusive`, not a gap in the rules.
- **The record is missing, empty, damaged or too large.** The report says so. Readable entries are still judged, bad ones are
  counted and skipped, and the rest of the toolkit keeps working.
- **An entry has an unknown scenario, an unknown value, extra text, or an address outside the lab's networks.** The entry is
  rejected and counted, and its text is not repeated in the report. An entry written for an earlier version of the expectations is not judged, and
  is counted apart.
- **The clocks of the attacker and the server differ.** A small tolerance applies; an entry dated in the future is rejected.
- **The lab's attacker runs a test against an external server.** That run is never recorded.

## Requirements *(mandatory)*

### Functional Requirements

**The run record**

- **FR-001**: The lab's attacker MUST record every run against `lab-01`: the run's id, the scenario, the sources, the start and
  the end, the expected signals, the number of attacks launched for each, whether a block is expected, and the observed
  result.
- **FR-002**: Every value in the record MUST be an identifier, a time, a count, a lab address or a value from a fixed list. The record
  MUST NOT hold payloads, requests, account names, passwords, keys or free text.
- **FR-003**: Each scenario MUST declare its expected signals, or that there is nothing to detect, and whether a block is
  expected, in a form that a program can read. What people read about the scenario MUST NOT contradict it.
- **FR-004**: The attacker MUST record facts only. It MUST NOT write an outcome, a finding or a recommendation.
- **FR-005**: `lab-01` MUST be able to read the record and MUST NOT be able to change it. No new way to send data to the toolkit
  over the network may be added for it.
- **FR-006**: Runs against an external server MUST NOT be recorded.

**The judgement**

- **FR-007**: The toolkit MUST give every finished test exactly one of the five outcomes, by fixed rules and without an AI.
- **FR-026**: For each test the toolkit MUST count the attacks launched and the attacks seen. A detected test with fewer seen than
  launched MUST be marked partial, and the outcome stays the detected one. When the two numbers are not comparable, the report
  MUST say so. One attack reported by several guardians MUST count once.
- **FR-008**: Detection and block MUST be established from the server's own logs and guardians. The attacker's observed result
  MUST NOT, alone, prove either. A block that came after the attack succeeded MUST NOT count, and the report MUST say that it
  came too late.
- **FR-027**: An expected signal MUST be an attack type or a posture finding that the toolkit already has. A posture finding MUST
  count as detected only if it appeared because of the run. This feature MUST NOT add a detection.
- **FR-028**: A scenario with nothing to detect MUST be listed without an outcome and outside the totals. If a signal from its source
  appears during the run, the report MUST add the note "unexpected signal" and name the signal. A signal that another run
  explains MUST NOT raise the note.
- **FR-009**: Only evidence from the test's sources and period, with a stated tolerance, may count.
- **FR-010**: `missed-rule-gap` MUST be given only when every guardian needed to see the attack was working during the run.
- **FR-011**: When the facts do not allow a judgement, the outcome MUST be `inconclusive` with a reason from a fixed list. The
  report MUST NOT guess.
- **FR-012**: The toolkit MUST judge a run by itself soon after it ends, without waiting for an agent to ask. A later change of the
  server MUST NOT change an outcome already given.

**The report**

- **FR-013**: An agent MUST be able to read the report over MCP with a key that can only read, for all kept runs or for one.
- **FR-014**: For each test the report MUST give the scenario, the sources, the period, the expected and the reported
  signals, the outcome, the attacks launched and seen, the partial mark, the evidence in fixed terms, and who should act.
- **FR-015**: The report MUST give the totals for each outcome, the number of partial tests, and state how many entries were rejected.
- **FR-016**: A `detected-not-blocked` or `missed-guardian-gap` test MUST name the posture finding that explains it, when one was
  open, and the catalogue fix for that finding, when one exists.
- **FR-017**: A `missed-rule-gap` test MUST NOT be linked to a fix of the server.
- **FR-018**: Each test MUST be compared with the latest earlier run of the same scenario whose outcome is not `inconclusive`, and
  MUST show that outcome: improved, unchanged, worse, not comparable, or no earlier run. With the same outcome, more attacks seen out of the same number launched is improved, and fewer
  is worse. A test whose attack took place before and could not take place now, with the service it needs running and its source
  not banned at the start, is improved.

**Safety**

- **FR-019**: The report MUST be offered only on a host with the lab marker. Without it, the record MUST NOT be read at all.
- **FR-020**: The record MUST be treated as untrusted: checked against the fixed lists before use, and never a source of
  instructions, commands or targets.
- **FR-021**: The report MUST NOT contain text taken from the record that is not on a fixed list, nor text the attacker wrote in
  the logs.
- **FR-022**: Reading the report MUST change nothing on the server and MUST NOT create a proposal or an action. No role or key
  may gain power through this feature.
- **FR-023**: The report MUST state that it describes the lab's test server, not a customer's.
- **FR-024**: This feature MUST NOT add an attack, a payload, a target or a way out of the lab's networks.

**Documentation**

- **FR-025**: The technical reference and the lab's guide MUST describe the report, its outcomes and its limits, and the
  changelog MUST announce it.

### Key Entities

- **Run record**: the facts about one run, written by the attacker: id, scenario, steps, sources, period, expected signals, attacks
  launched for each, whether a block is expected, observed result.
- **Scenario expectation**: what a scenario should cause: expected signals or nothing to detect, the guardians needed to see it,
  whether a block is expected.
- **Test result**: the judgement of one test: outcome, attacks launched and seen, partial mark, evidence, reason, who acts, the linked finding and fix.
- **Report**: the judged runs, their totals, the comparison with earlier runs, and the entries rejected.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Every existing lab scenario has a declared expectation, and 100% of finished runs show an outcome or "nothing to
  detect" within two minutes of their end.
- **SC-002**: For a set of prepared cases that covers all five outcomes, the report gives the expected outcome in 100% of them,
  and the same answer each time.
- **SC-003**: A person learns which attacks were missed or not blocked, and who should act, with one question to their agent.
- **SC-004**: In 100% of the tested cases, a gap in the toolkit's rules is never presented as a change for the administrator.
- **SC-005**: After a fix that closes a gap, repeating the scenario shows it as improved, with no manual comparison.
- **SC-006**: On a host without the lab marker, no tested record, valid or forged, produces any report content.
- **SC-007**: In 100% of the tested records with instructions, payloads or unknown values inserted, none of that text appears in
  the report.

## Assumptions

- **Only existing scenarios.** garak, Promptfoo and a larger set of prompt injections come later, each with its own
  specification. They may use the same record.
- **"Nothing to detect" is not a sixth outcome.** The five outcomes apply to scenarios that should be seen. Two VPN scenarios
  should leave no trace, and calling them missed would be wrong. An unexpected signal is a note, not an outcome.
- **Several expected signals give several tests.** One outcome for a whole scenario would hide a type that was missed.
- **Outcomes are kept from the moment of judgement**, because the logs rotate and guardians change. The toolkit keeps them in its
  own state, as it does for proposals. This is not a power of the agent.
- **Retention**: at least the latest 100 runs. They survive a rebuild of `lab-01`, and `make lab-reset` deletes them.
- **Who may read it**: any key that may already read the toolkit. The report reveals nothing that such a key cannot see today.
- **How advice reaches the administrator does not change**: the agent explains or proposes, and a person decides on the server.
- **The attacker's container is trusted to run the lab, not to write safe text.** That is why its record is checked.
- The posture checks, the fix catalogue and the lab marker exist already and are reused.

## Out of Scope

- Reports on external or customers' servers, even when a person has armed an authorised external test.
- Launching a scenario, or repeating a test, from an agent.
- Applying or proposing a fix automatically.
- Measuring false positives on legitimate traffic.
- Showing the report on the monitoring page or in the attack console: this first version is over MCP only. A page may follow, on the
  same data.
- Judging how well an AI agent understands the report.
