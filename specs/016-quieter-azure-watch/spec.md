# Feature Specification: A quieter watch of Azure that says what is missing

**Feature Branch**: `016-quieter-azure-watch`

**Created**: 2027-01-01

**Status**: Approved by the owner on 2027-01-01, with the answers in Clarifications

**Input**: User description: "We must remove the noise. Check whether we can read everything from Defender, otherwise I must ask the CTO for the permissions. Open a specification and let us take care of the missing parts."

It builds on [clearer Azure alerts](../014-clearer-azure-alerts/spec.md) and on
[one MCP server](../015-one-mcp-server/spec.md). It changes when the watch sends a message, so a person approves this
specification before anything is built.

The names and addresses below are invented.

## Why

The first real week of a machine that watches four workspaces showed three things.

**Everything is new when nothing is known.** The database servers began to send their audit logs three days before.
The rule "database login from a new origin" compares with the 30 days before, and a network becomes an account's own
only after 7 days. With three days of history, every login of every application was a new origin: about 100 of the
112 signals of one workspace, each worth a High message. One real attack was in the same days (a password guessed
101 times from outside, never entered): it was one line among a hundred.

**The guided setup does not know every name of the organisation's own resources.** A database account answers on its
own name, on one name for each region, and on another for its graph interface. An AI account answers on several
names. The setup reads one name for each resource, so the application's calls to the others were reported as
"unapproved host", Critical, 18 times, for resources that are the organisation's.

**What is missing is said, but not what to ask.** On every workspace one source could not be read because its logs are
not sent there; on three workspaces nothing could be read because the machine's identity has no role. The check says
both, in a hundred lines, at every run. The owner could not tell which of the two needs a permission and which needs a
setting, and was about to ask the wrong thing of the person who runs the subscription. A source that a workspace will
never receive, by choice, is reported as a fault for ever, and keeps the whole watch "not healthy".

## Clarifications

### Session 2027-01-01

- Q: While a database server's audit logs have less than 7 days of history, what goes to the channel for a login from
  a new origin? → A: One summary a day for each watch, with the detail in the report and in the MCP answers. Logins
  that were refused and then entered go on alerting at once.
- Q: What do "the missing parts" include? → A: All three: a request ready for the person who runs the subscription;
  the host names the setup does not find; and a way to say that a source is not expected in a workspace.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - The first days of a database's logs (Priority: P1)

A database server starts to send its audit logs to the workspace. For the first 7 days the watch has nothing to
compare with. It keeps every login from a new origin in its report and in the MCP answers, and sends one summary a
day: how many accounts and addresses it saw for the first time, on which servers, and when the learning ends. What
does not depend on history goes on alerting at once.

**Why this priority**: It is nine tenths of the noise, and it buried a real attack.

**Independent Test**: Give the watch a server whose first audit record is two days old, with logins of five accounts
from eight addresses. No message for a single login is due; one summary is, and it counts five accounts and eight
addresses. Eight days after the first record, a login from an address never seen is a message again.

**Acceptance Scenarios**:

1. **Given** a server whose audit logs the watch first read less than 7 days ago, **When** an account logs in from a
   new origin, **Then** the signal is in the report and in the MCP answers, marked as learning, and no message for
   that login alone is sent.
2. **Given** signals marked as learning, **When** a day has passed since the last summary, **Then** one message for
   the watch says how many accounts, addresses and servers, names the day the learning ends, and says that the detail
   is in the report.
3. **Given** a server in its learning days, **When** logins are refused, or refused and then entered, **Then** the
   message is sent at once, as today.
4. **Given** a server in its learning days, **When** any other rule of the watch matches, **Then** it behaves as today.
5. **Given** a server whose learning ended, **When** an account logs in from an address in a network it never used,
   **Then** the message is sent as [014](../014-clearer-azure-alerts/spec.md) says.
6. **Given** a watch that already read a server for more than 7 days, **When** this version is installed, **Then** that
   server is not learning.
7. **Given** a server whose logs stop for some days and come back, **When** the watch reads them again, **Then** the
   server does not start learning again.
8. **Given** a login by a person's account, not an application's, in the learning days, **When** it is in the summary,
   **Then** the summary names that account, so that a person's login is never only a number.

---

### User Story 2 - The setup knows every name of your own resources (Priority: P1)

The guided setup reads, for each resource of the organisation, every host name that Azure itself gives to it: for a
database account also the name of each region and of its graph interface, for an AI account each of its endpoints.
Those names are proposed under "yours" with the resource they belong to, and a person says yes.

**Why this priority**: A Critical message for the organisation's own database teaches people to ignore Critical.

**Independent Test**: With an inventory that holds a database account with two regions and a graph interface, and an
AI account with three endpoints, the proposal places each of those host names under "yours", with the resource's name.
A host that differs by one character is "not placed".

**Acceptance Scenarios**:

1. **Given** a database account with a name for each region, **When** the application called a regional name,
   **Then** the setup proposes it under "yours" with the account it belongs to.
2. **Given** a database account with a graph interface, **When** the application called that name, **Then** it is
   proposed under "yours".
3. **Given** an AI account with several endpoints, **When** the application called any of them, **Then** it is
   proposed under "yours".
4. **Given** a host whose name only resembles a resource's, **When** the proposal is made, **Then** it is "not
   placed": a name is matched exactly, never by a pattern or an ending.
5. **Given** a host of the cloud's platform that serves every organisation, such as where telemetry is sent, **When**
   the proposal is made, **Then** it is shown under the platform's group with its warning, never under "yours".
6. **Given** the proposal, **When** a person does not say yes, **Then** nothing is approved.

---

### User Story 3 - A request ready for whoever runs the subscription (Priority: P2)

For everything that the watch cannot read, the machine says who must do what, in words that can be sent as they are:
a role for the machine's identity on a workspace; a setting that sends a product's alerts to a workspace; a setting
that sends a database server's audit logs to a workspace. It tells apart "the machine may not read" from "the logs are
not there", because they are asked of different people in different words.

**Why this priority**: Without it the gaps stay open, and the watch is trusted for what it does not see.

**Independent Test**: With one watch refused by the workspace and one whose workspace has no table of security alerts,
the request has two entries: the first asks for the reading role on that workspace for the machine's identity, the
second asks to send the security alerts to that workspace and says that no role is missing.

**Acceptance Scenarios**:

1. **Given** a workspace that refuses the machine's identity, **When** a person asks for the request, **Then** it
   names the workspace, the identity and the one role to give, and nothing else.
2. **Given** a workspace the machine reads, where a source's table does not exist, **When** a person asks for the
   request, **Then** it says that the logs are not sent there, what to switch on, and that no role is missing.
3. **Given** several watches with the same gap, **When** a person asks for the request, **Then** the gap is written
   once, with the workspaces it concerns.
4. **Given** nothing missing, **When** a person asks, **Then** the answer says so in one line.
5. **Given** the request, **When** it is read, **Then** it holds no key, no password and no address of the machine
   that the reader does not need.
6. **Given** the check on the machine, **When** a watch has the same fault on every source, **Then** the check says it
   once for that watch, not once for each source and each query.

---

### User Story 4 - A source that is not expected here (Priority: P2)

A person on the machine says that a source is not expected in a workspace: the audit logs of the databases go to one
workspace only, so the others will never have them. The watch stops calling it a fault. The report, the coverage and
the check go on saying that the source is off there by a person's choice, so that nobody reads "healthy" as "every
source is watched".

**Why this priority**: A fault that never goes away hides the one that appears tomorrow.

**Independent Test**: Say that one source is not expected in one watch. The check has no note for it; the report lists
it as not expected, by choice; the watch is healthy if the rest is; the single answer for all the watches still names
the source as not watched there.

**Acceptance Scenarios**:

1. **Given** a source that never reached a workspace, **When** a person on the machine says it is not expected there,
   **Then** the check no longer reports it as missing.
2. **Given** a source not expected by choice, **When** an agent asks for the watch's report, **Then** the source is
   listed as not expected, apart from the sources that are read and from those that fail.
3. **Given** a watch whose only fault was that source, **When** it is not expected any more, **Then** the watch is
   healthy, and the answer still says which sources are not watched there.
4. **Given** a source not expected by choice, **When** its logs do reach the workspace, **Then** the check says so, and
   a person decides to watch it.
5. **Given** an AI agent or the page, **When** it tries to say that a source is not expected, **Then** it cannot: only
   a person on the machine does.
6. **Given** the guided setup, **When** a source is not found in a workspace, **Then** it asks whether the source is
   expected there.

---

### Edge Cases

- The watch loses its memory (a new machine, a deleted state): every server starts learning again. The summary says
  that the watch is learning and until when. Nothing an attacker writes in a log can cause it.
- A new database server appears months later: it learns for its own 7 days; the servers already known do not.
- Learning and an approved origin: a login from an origin a person approved is not in the summary's count of unknown.
- A hundred accounts in one summary: the message stays within its length and says how many it left to the report.
- Two watches that read the same server: each learns on its own.
- A server with no audit record at all in the month before the watch first reads it cannot be told from a new one: its
  first login starts its learning days.
- What is seen in the learning days becomes what the account "used before": the summary says so, and shows addresses.
- A resource with so many regional names that the inventory grows: the proposal still comes in pages.
- A host name that Azure gives to two resources: shown with both, proposed once.
- The request names a workspace whose name a person chose: it is written cleaned, as the check writes it.
- A person tries to say that the last source of a watch is not expected: it is refused. A watch that reads nothing
  is stopped, not emptied.
- A source said to be not expected on a workspace the machine may not read: the role is still in the request.

## Requirements *(mandatory)*

### Functional Requirements

**Learning**

- **FR-001**: The watch MUST remember, for each database server, when it first read an audit record of that server,
  and MUST treat the server as learning for 7 days from then.
- **FR-002**: A login from a new origin on a learning server MUST be kept as a signal in the report and in the MCP
  answers, marked as learning, and MUST NOT cause a message of its own.
- **FR-003**: The watch MUST send at most one summary a day for each watch while it holds learning signals not yet
  summarised: the number of accounts, of addresses and of servers, the names of the accounts of people, the day the
  learning ends, and where the detail is.
- **FR-004**: Learning MUST change only the rule for a login from a new origin. Refused logins, refused logins that
  then entered, and every other rule MUST behave as before.
- **FR-005**: Learning MUST end by itself after 7 days and MUST NOT start again for a server the watch already knows,
  whatever the logs say and whatever gap they have. Nothing an agent can call MUST be able to start, lengthen or end
  it.
- **FR-006**: On the upgrade, a server the watch has read for more than 7 days MUST NOT be learning.
- **FR-007**: A signal kept during learning MUST NOT be dropped when learning ends: it stays in the report for as long
  as any other signal.

**Host names**

- **FR-008**: The guided setup MUST read every host name that Azure itself gives to a resource of the kinds it
  already reads, including the name of each region and of the graph interface of a database account, and each
  endpoint of an AI account.
- **FR-009**: A host MUST be placed under "yours" only when it is exactly one of those names. No pattern, ending or
  likeness MUST place a host.
- **FR-010**: A host of the cloud's platform that serves every organisation MUST NOT be placed under "yours".
- **FR-011**: The setup MUST go on approving nothing without a person's yes, and MUST go on reading only properties
  where Azure writes a host name, never free text.

**The request**

- **FR-012**: A person on the machine MUST be able to get, in one step, the list of what the watches cannot read,
  each entry with: what is missing, on which workspaces, who can give it, and the exact thing to ask.
- **FR-013**: The list MUST tell apart a refusal (a role is missing) from logs that are not in the workspace (a
  setting is missing), and MUST NOT ask for a role where none is missing.
- **FR-014**: The list MUST hold no secret, and MUST write the names that come from Azure cleaned.
- **FR-015**: The check on the machine MUST say one fault of one watch once, and MUST point to the request.
- **FR-016**: Getting the request MUST change nothing, on the machine or in Azure.

**Not expected**

- **FR-017**: A person on the machine MUST be able to say, for one watch, that a source is not expected, and to take
  that back. Neither an MCP tool nor the page MUST be able to.
- **FR-018**: A source not expected MUST NOT be read, MUST NOT be a fault in the check, and MUST NOT make the watch
  unhealthy.
- **FR-019**: The report of a watch, the coverage and the single answer for all the watches MUST list the sources not
  expected, apart from those read and those that fail, and MUST say that they are not watched there.
- **FR-020**: The check MUST say when the logs of a source not expected are in the workspace after all.
- **FR-021**: The last source of a watch MUST NOT be said to be not expected: the command refuses, and says to stop
  the watch instead.
- **FR-022**: The guided setup MUST ask, for a source it does not find in a workspace, whether it is expected there.

**Everywhere**

- **FR-023**: The watch MUST go on only reading. Nothing in this feature approves a host or an origin.
- **FR-024**: Text that comes from the logs or from Azure MUST stay untrusted in the summary, in the request and in
  the answers.
- **FR-025**: The guide of the watch, the reference and the changelog MUST describe the learning days, the request and
  the sources not expected.

### Key Entities

- **Learning server**: a database server whose audit logs the watch first read less than 7 days ago.
- **Learning summary**: the one message a day that counts what was new on learning servers.
- **Names of a resource**: every host name that Azure itself gives to one resource.
- **Gap**: something a watch cannot read, with its cause: a refusal, or logs that are not there.
- **Request**: the gaps written for the person who can close them.
- **Source not expected**: a source that a person said a workspace will not receive.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: On a workspace whose database logs are three days old, with 40 accounts and 15 addresses, the watch
  sends 1 message a day about new origins, where it sent one for each account.
- **SC-002**: In the same days, 100% of the refused logins that then entered are said at once.
- **SC-003**: Eight days after a server's first record, a login from a network never seen is said within one reading
  of the watch.
- **SC-004**: With a database account in two regions with a graph interface, and an AI account with three endpoints,
  0 of their host names are "not placed".
- **SC-005**: A host that differs from a resource's name by one character is placed under "yours" 0 times.
- **SC-006**: With three watches refused by their workspaces and four without one source's logs, the request has 2
  entries, and the check says each watch's fault once.
- **SC-007**: After a person says that a source is not expected, the check has 0 notes for it, and 100% of the
  answers about that watch still name it as not watched.
- **SC-008**: No MCP tool and no page can change what is learning, what is approved or what is expected.

## Assumptions

- 7 days is the time that [014](../014-clearer-azure-alerts/spec.md) already asks before a network is an account's
  own. The learning days are the same number, so that the day learning ends is the day the first networks are known.
- The summary goes to the same channel as the other messages of the watch.
- An account of a person is told from an application's by its form in the audit logs, as the messages of 014 already
  show it.
- Internal addresses stay as they are: never proposed, approved one by one by a person. They are not part of this
  feature.
- The three external map services and the other hosts that are not the organisation's stay "not placed": a person
  names them or not.
- The request is text for a person to send. The machine sends it to nobody.
- Sending a product's alerts or a server's audit logs to a workspace is done in Azure by a person. The machine cannot
  and does not.
