# Feature Specification: The list of abuse reports for an agent

**Feature Branch**: `specs-005-006`

**Created**: 2026-12-29

**Status**: Approved by a person on 2026-12-29

**Input**: User description: "The MCP server must give an external AI agent, connected to it, the list of the abuse reports to send, with their details. Whether to send them automatically or with a person in the loop is the agent's job. I only need the list and the details of the reports."

It goes with [Protect a person's bans](../001-protect-person-bans/spec.md), which it does not change.

## Why

When an address attacks a server, it is worth telling whoever runs its network. That is an abuse report: an e-mail to the
network's abuse desk, with what was seen and when. Intrusion Sentinel already writes it for one address, with the
recipient, the text and the evidence, and an agent can read it over MCP.

What an agent cannot do today is ask: **which reports are there to send?** It has to know the address first. So an
organisation that wants its own agent to handle the reports, with its own rules and its own mail, has nothing to start
from.

This feature gives that list, and nothing more. Intrusion Sentinel says what could be reported and prepares each
report. Sending, and whether a person looks first, belongs to the agent and to whoever runs it.

### What this does not change

- **No power is added to an agent inside Intrusion Sentinel.** The list and the details are read-only.
- **The constitution is not changed.** The action `report-abuse`, which a person approves on the server, stays as it is
  for whoever uses it.
- **Intrusion Sentinel sends nothing.** As today, it has no mail of its own.

### Terms

- **Abuse report**: the package for one address: the recipient, the subject, the text, the evidence with its checksum.
- **Candidate**: an address for which a report is worth sending, by the toolkit's own rules.
- **The agent**: an AI agent outside Intrusion Sentinel, connected to its MCP server with a key.

## Clarifications

### Session 2026-12-29

- Q: Should an agent be able to send a report alone, by a rule of Intrusion Sentinel? → A: No. A first draft of this
  specification said so and was wrong. Intrusion Sentinel only gives the list and the details. Sending, automatically or
  with a person in the loop, is decided in the agent.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - An agent asks which reports there are to send (Priority: P1)

An agent connected over MCP asks for the abuse reports of the last days. It gets a list: for each candidate the address,
its network and who runs it, what it did in a few words, how serious, when, whether an abuse desk is known, and whether a
report was already sent. The agent decides what to do with each.

**Why this priority**: it is the request.

**Independent Test**: with stored logs of three attackers of two networks and one harmless scanner, the list has the
attackers, grouped as the toolkit groups them, and not the scanner.

**Acceptance Scenarios**:

1. **Given** addresses the toolkit counts as attackers in the period, **When** an agent asks for the list, **Then** each
   is there once, with its network, what it did, its level, the first and last time, and the abuse desk if known.
2. **Given** an address that is a trusted source, private, or only a harmless scanner, **When** the list is asked,
   **Then** it is not there.
3. **Given** an address whose network has no abuse desk the toolkit can find, **When** the list is asked, **Then** it is
   there, marked as not sendable, with the reason.
4. **Given** a report that a person approved and that was recorded as sent, **When** the list is asked, **Then** it is
   marked as already sent, with the time.
5. **Given** no candidate in the period, **When** the list is asked, **Then** the answer is an empty list, and says so.
6. **Given** more candidates than one answer carries, **When** the list is asked, **Then** the most serious come first
   and the answer says how many were left out.

---

### User Story 2 - An agent reads one report in full (Priority: P1)

For a candidate of the list, the agent asks for the report. It gets the package as the toolkit wrote it: to whom, the
subject, the text, and the evidence with its checksum. Every piece of text that an attacker may have written is marked.

**Why this priority**: a list without the reports is only a list of addresses. The agent would write the text itself,
and then it, not the toolkit, would choose the words.

**Independent Test**: for one candidate, the report read over MCP has every part, and the same text as the page shows.

**Acceptance Scenarios**:

1. **Given** a candidate of the list, **When** the agent asks for its report, **Then** it gets the recipient, the subject,
   the text and the evidence with its checksum.
2. **Given** text taken from a log, **When** it is returned, **Then** it is marked as untrusted, and it is in the evidence
   only: never in the recipient or in the subject.
3. **Given** an address that is not a candidate, **When** its report is asked, **Then** the answer says why there is none.
4. **Given** the report as the page shows it to an administrator, **Then** the agent gets the same, with nothing missing.

---

### User Story 3 - The person who runs the agent knows what they are given (Priority: P2)

Whoever connects an agent reads, in the guide and in the answers themselves, what the list is and is not: a proposal of
the toolkit, written from logs that attackers can influence, that nobody at Intrusion Sentinel approved.

**Why this priority**: the decision to send moves to the agent. The people who build that agent must know that the
check a person made on the server is no longer there unless they put one.

**Independent Test**: the answer of the list carries the notice; the guide has the section.

**Acceptance Scenarios**:

1. **Given** the list, **When** it is returned, **Then** it says that the reports were not approved by a person, and that
   a report cannot be taken back once sent.
2. **Given** a candidate seen only in packets that can be forged, **When** it is in the list, **Then** it is marked so,
   apart from those that made real connections.
3. **Given** the guide, **Then** it says what the agent should check before sending, and recommends a person in the loop
   for the candidates that are marked as possibly forged.

---

### Edge Cases

- An attacker forges packets from an innocent address so that it is reported: the candidate is in the list, marked as
  seen only in packets. The toolkit says it; the agent decides.
- An attacker writes text into a log line hoping the agent reads it as an instruction: the text is in the evidence,
  marked untrusted, and the answer says that it is evidence.
- Many addresses of one network: each is a candidate, and the answer says that they share the network and the desk.
- The same list is asked twice: it is the same, apart from what happened meanwhile. Asking changes nothing.
- An agent sent a report on its own and Intrusion Sentinel does not know: the candidate stays in the list as not sent.
  The agent keeps its own record. Recording a send that no person approved is outside this feature.
- With the [Azure-only mode](../004-azure-only-mode/spec.md) on, the abuse desk comes from what that mode allows; where
  it gives none, the candidate is marked as not sendable.
- A key that may only read is enough for the list and for the reports.
- The server in `azure` mode watches an application, not addresses that attack a host: it has no such list, and its MCP
  server does not offer it.

## Requirements *(mandatory)*

### Functional Requirements

**The list**

- **FR-001**: The MCP server MUST offer the list of the candidates for an abuse report in a period that the agent gives.
- **FR-002**: A candidate MUST be an address the toolkit itself counts as an attacker. Trusted sources, private
  addresses and harmless scanners MUST NOT be candidates.
- **FR-003**: For each candidate the list MUST give: the address, its network and who runs it, what it did in short, its
  level, the first and last time it was seen, the abuse desk if known, and whether a report can be sent.
- **FR-004**: The list MUST say, for each candidate, whether it made real connections or was seen only in what can be
  forged.
- **FR-005**: The list MUST say, for each candidate, what Intrusion Sentinel knows of its report: never asked, waiting
  for a person, approved, recorded as sent.
- **FR-006**: The list MUST put the most serious first, carry at most a fixed number of candidates, and say how many it
  left out.

**One report**

- **FR-007**: For a candidate, the agent MUST be able to read the whole report: recipient, subject, text, evidence with
  its checksum. It MUST be the same as the page shows.
- **FR-008**: The recipient, the subject and the text MUST be the toolkit's. The agent cannot give or change them here.
- **FR-009**: Text taken from a log MUST be marked as untrusted and MUST appear only in the evidence.

**What stays as it is**

- **FR-010**: The list and the reports MUST be read-only. Asking for them MUST change nothing on the server.
- **FR-011**: No writing tool is added or changed, and no action. What an agent may decide alone inside Intrusion
  Sentinel stays what it is.
- **FR-012**: A key that may only read MUST be enough.
- **FR-013**: Intrusion Sentinel MUST NOT send any report itself.

**Telling**

- **FR-014**: The answer of the list MUST carry a short notice: the reports are a proposal written from logs, no person
  approved them, a report cannot be taken back.
- **FR-015**: The guide MUST say what the list is, what the agent should check before sending, and when a person should
  look first.
- **FR-016**: The same list MUST be available over the REST API, with the same rules, as every MCP tool is.

### Key Entities

- **Candidate**: address, network, who runs it, what it did, level, times, abuse desk, sendable or why not, real
  connections or not, the state of its report.
- **Abuse report**: recipient, subject, text, evidence, checksum.
- **Notice**: what the list is and is not.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: An agent goes from "which reports are there" to the full text of one of them in two requests.
- **SC-002**: In the tests, no trusted source, private address or harmless scanner is ever in the list.
- **SC-003**: In the tests, asking for the list and for a report changes nothing on the server: its state before and
  after is the same.
- **SC-004**: For every candidate, the report read over MCP is the same as the one the page shows.
- **SC-005**: Every candidate seen only in what can be forged is marked so: in the tests none is missed.
- **SC-006**: A person who connects an agent finds in the guide, in under five minutes, what to check before sending.

## Assumptions

- The agent has its own mail and its own rules. Whether it sends alone or asks a person is decided there, by whoever
  runs it. Intrusion Sentinel takes no part in that decision and does not know its outcome.
- "The list of the reports to send" means the candidates of the period, not a queue that the server keeps: nothing is
  stored for it, and it is worked out again at each request.
- The period is at most the one the other tools accept. The default is the last 7 days.
- The report for one address already exists as a read-only tool. This feature adds the list, and checks that the report
  misses nothing the page shows.
- Letting an agent record that it sent a report which no person approved would be a writing tool with more power. It is
  left out on purpose. If it is wanted, it needs its own specification.
- No customer's or tenant's name is written in the repository.
