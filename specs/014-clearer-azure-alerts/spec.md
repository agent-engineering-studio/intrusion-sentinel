# Feature Specification: Fewer and clearer messages for a database login from a new origin

**Feature Branch**: `014-clearer-azure-alerts`

**Created**: 2026-12-31

**Status**: Draft

**Input**: User description: "Improve the messages that arrive on Teams from the watch of Azure, such as 'Database login from a new origin' with the same line twice, and remove the noise, to avoid false alarms."

It builds on [the watch of Azure](../003-azure-log-watch/spec.md). It changes what is worth a message and what is
not, so a person approves it before anything is built.

The examples below are invented: account names, addresses and servers of a real organisation are never written in a
specification.

## Why

The owner of a real watch received these two messages in one day, each marked as serious:

```text
AZURE · shop
Database login from a new origin
- DbAdmin from 198[.]51[.]100[.]43 (10:09 UTC)
- DbAdmin from 203[.]0[.]113[.]17 (10:09 UTC)
- DbAdmin from 203[.]0[.]113[.]17 (10:09 UTC)
- an application's identity from 203[.]0[.]113[.]252 (12:42 UTC)
```

```text
AZURE · shop
Database login from a new origin
- app_shop from 192[.]0[.]2[.]141 (12:22 UTC)
- app_shop from 192[.]0[.]2[.]141 (12:22 UTC)
```

Two things are wrong with them.

- **The same line twice.** The watch keeps one signal for each account, address and database server, and the line
  shows only the account and the address. The same login on two servers is two lines that a reader cannot tell apart.
- **An alarm for the application's own address.** An application in the cloud leaves through addresses that the cloud
  gives it and changes. Each change is "a new origin", and the application's own account is reported as if someone
  had taken its password. A person who receives that message every few days stops reading it, and then misses the one
  that matters.

A message nobody reads protects nothing. But the opposite mistake is worse: an attacker can rent an address in the same
cloud, so "it is an address of the cloud" must never be enough to stay silent.

## Clarifications

### Session 2026-12-31

- Q: What does a login from a new address in a network the same account already used become? → A: No message; it stays
  in the report as a known origin.
- Q: Who finds the origins the organisation calls its own? → A: The guided setup proposes them from the organisation's
  own resources and a person approves; a person can also name one by hand.
- Q: How far does this work go? → A: This rule, and "no line twice" for every rule. The other rules stay as they are.
- Q: What are the "massive tests"? → A: Trials of the application on Azure. Another specification.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - One line for each account, and no line twice (Priority: P1)

A person on call reads the message on a phone. For each account there is one line, which says in plain words what is
new: from how many addresses, which ones, on which database servers, with which program. No two lines of a message are
alike, whatever the rule.

**Why this priority**: It is what the owner saw, it needs no decision about what is noise, and it is useful alone.

**Independent Test**: Give the watch one account that logs in from two new addresses, one of them on two servers.
The message has one line for that account, with the two addresses and the two servers.

**Acceptance Scenarios**:

1. **Given** one account that logs in from one new address on two database servers, **When** the message is written,
   **Then** it has one line for that account, which names the address once and both servers.
2. **Given** one account that logs in from three new addresses, **When** the message is written, **Then** it has one
   line for that account with the three addresses, and the time of the last login.
3. **Given** two accounts with new origins, **When** the message is written, **Then** it has two lines, the one with
   the most new addresses first.
4. **Given** a login with a program name, **When** the line is written, **Then** it says the program, marked as a name
   the client chose.
5. **Given** an account with more new addresses than fit in a line, **When** the line is written, **Then** it lists the
   first ones and says how many more there are.
6. **Given** any message of any rule, **When** two of its lines would be the same text, **Then** only one is written,
   and it says how many signals it stands for.
7. **Given** an account or a program name written to mislead a reader or an AI, **When** the line is written, **Then**
   it is cleaned and never a link, as today.

---

### User Story 2 - An origin the organisation knows is not an alarm (Priority: P1)

The organisation's own application logs in to its database from a new address of the same network it always used, or
from an address a person approved as the organisation's own. The watch does not send a serious message for it. It still
keeps the login: the report and the answers to an AI agent show it, marked as a known origin.

**Why this priority**: It is the noise. Without it the message stays a false alarm, only better written.

**Independent Test**: Give the watch an account that logged in from one address for a month, then from another address
of the same network. No message leaves; the report lists the login as a known origin. Then the same account from a
network never seen: the message leaves.

**Acceptance Scenarios**:

1. **Given** an account that used an address of a network in the days before, **When** it logs in from another address
   of that network, **Then** no message leaves, and the login is in the report as a known origin.
2. **Given** an address a person approved as the organisation's own, **When** an account logs in from it, **Then** no
   serious message leaves for it.
3. **Given** an account that logs in from a network it never used and nobody approved, **When** the watch reads it,
   **Then** the serious message leaves, exactly as today.
4. **Given** a watch where nobody approved anything, **When** an account logs in from a network it never used,
   **Then** the watch is no quieter than before this feature.
5. **Given** a login that did not become a message, **When** a person or an AI agent reads the report of the watch,
   **Then** the login is there, with why it was not a message.
6. **Given** another account that logs in from a network only a different account used before, **When** the watch
   reads it, **Then** it is a new origin for that account: what one account did never makes an origin known for another.
7. **Given** an approved origin and an account that never used it before, **When** it logs in from there, **Then** the
   report says so, because an approved address used by a new account is still worth a look.

---

### User Story 3 - The organisation's own origins are found, and a person approves them (Priority: P2)

A person sets the watch up, or comes back to it after a false alarm. They do not look addresses up by hand: the guided
setup finds the addresses the organisation's own resources leave from, shows them with the resource each belongs to,
and approves nothing before a yes. A person can also name an address or a network by hand.

**Why this priority**: The first two stories already remove most of the noise. This one removes the rest and makes the
approval something a person can do in a minute.

**Independent Test**: Run the guided setup on a subscription with one application: it shows that application's outgoing
addresses and asks. After a yes, a login from one of them is a known origin.

**Acceptance Scenarios**:

1. **Given** a person who names a network as the organisation's own, **When** the watch starts again, **Then** logins
   from it are known origins.
2. **Given** a network so wide that it covers a large part of the internet or of a cloud, **When** a person names it,
   **Then** it is refused, with the reason.
3. **Given** an address written as it appears in a message, with its dots in brackets, **When** a person names it,
   **Then** it is accepted.
4. **Given** the list of approved origins, **When** a person or an AI agent asks the watch what it considers known,
   **Then** the list is shown.
5. **Given** an AI agent with any key, **When** it tries to add an origin to the list, **Then** there is no way to do
   it: only a person on the machine does.

---

### User Story 4 - The message says what to do with it (Priority: P3)

The message that does leave ends with one sentence that tells the reader the two things to check and how to stop the
message if the origin is their own.

**Independent Test**: A person who never saw the toolkit reads the message and can say what to check and what to run.

**Acceptance Scenarios**:

1. **Given** a message for a new origin, **When** a person reads it, **Then** it says to ask the account's owner
   whether they know the address, and how to approve the origin if it is the organisation's own.
2. **Given** a message in Italian or in English, **When** it is written, **Then** the sentence is in that language.

---

### Edge Cases

- The same account, address and server, with a new program name each time: one signal, as today, so that changing
  names cannot bury another login.
- An address in the logs that is empty or not an address: it has no network, so it is never a known origin.
- IPv6: the network of an address is counted in a way that fits IPv6, not by the rule for IPv4.
- The first days of a watch, with no month of history: the rule for the history is the one of today, and nothing is
  known by network before there is history.
- An address approved by a person that an attacker later obtains: the report still lists every login from it, with the
  account, so that a person can find it.
- More accounts with new origins than fit in a message: the rest goes in the next message, as today.
- A line that stands for many signals: all of them are marked as said, so that none is said again alone.
- A login that was a known origin and whose account then logs in from an unknown network: the second is a message.
- A watch upgraded with signals of the old kind still waiting: they are said once in the new form, never twice.

## Requirements *(mandatory)*

### Functional Requirements

**The message**

- **FR-001**: The message for a new origin MUST have one line for each account, which names the new addresses, the
  database servers and the program, and the time of the last login.
- **FR-002**: A line MUST list at most a fixed number of addresses and of servers, and say how many more there are.
- **FR-003**: No message of any rule MUST contain two lines with the same text: one is written, with the number of
  signals it stands for.
- **FR-004**: Every signal a line stands for MUST be recorded as said, so that none is said again before its time.
- **FR-005**: Every name that comes from the logs (account, program, server) MUST stay cleaned and never become a link,
  and text written for an AI MUST be left out, as today.
- **FR-006**: The message MUST end with one sentence that says what to check and how a person approves an origin that
  is the organisation's own, in the language of the alerts.

**What is a known origin**

- **FR-007**: An origin MUST be known for an account when the account itself logged in successfully, in the days
  before that the rule already compares with, from an address of the same network, and that network is not new for the
  account: it used it first at least a week before, and on more than one day. Such a login MUST NOT give a message.
  A login that was reported MUST NOT become a known origin by itself afterwards.
- **FR-008**: What one account did MUST NOT make an origin known for another account.
- **FR-009**: An origin MUST be known when a person approved its address or its network as the organisation's own.
- **FR-010**: "The address belongs to a cloud provider" MUST NOT by itself make an origin known.
- **FR-011**: With no approved origin, an account that logs in from a network it never used MUST give the same serious
  message as before this feature.
- **FR-012**: A login from a known origin MUST NOT be dropped: the report of the watch and the answers to an AI agent
  MUST list it, with the reason it was not a message (same network as before, or approved by a person).
- **FR-013**: A login from an approved origin by an account that never used that origin MUST be marked so in the report.

**Approving an origin**

- **FR-014**: Only a person MUST be able to approve or remove an origin, as root on the machine or through the guided
  setup, which reaches the machine with the person's own rights. No MCP tool, no key role and no AI agent can.
- **FR-015**: A network wider than a fixed size MUST be refused, with the reason, and so MUST anything that is not an
  address or a network.
- **FR-016**: An address MUST be accepted as a message shows it, with its dots in brackets.
- **FR-017**: The list of approved origins MUST be readable by a person and by an AI agent, and MUST NOT be changed by
  reading it.
- **FR-018**: The guided setup MUST find the outgoing addresses of the organisation's own resources, show each with the
  resource it belongs to, and approve nothing before a person's yes. A person MUST also be able to name one by hand.

**The rest**

- **FR-019**: The feature MUST NOT change any other rule's decision about what is a signal. For the other rules only
  FR-003 applies: no line twice.
- **FR-020**: The watch MUST still only read: nothing in Azure or in the database is changed.
- **FR-021**: The guide of the watch, the reference and the changelog MUST describe the new message, what a known
  origin is, and how a person approves one.

### Key Entities

- **Origin**: where a successful database login came from: an address, and the network it belongs to.
- **Known origin**: an origin of an account that the account used before (the same network), or that a person approved.
- **Approved origin**: an address or a network a person named as the organisation's own. It lives in the watch's
  settings, on the machine.
- **Line**: what a message says about one account: its new addresses, servers and program.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: For the two messages of "Why", the watch sends at most one line for each account, and no two lines
  alike: three lines in place of six.
- **SC-002**: In 100 messages of any rule built from test data with repeated signals, none has two lines with the same
  text.
- **SC-003**: An application's own account whose address changes inside the network it always used gives 0 serious
  messages in a month of test data, and every one of those logins is in the report.
- **SC-004**: An account that logs in from a network it never used, with nothing approved, gives the serious message
  in 100% of the cases, within the same time as before this feature.
- **SC-005**: A person approves an origin with one command or one line of settings, without looking an address up
  outside the message.
- **SC-006**: No call available to an AI agent changes the list of approved origins.

## Assumptions

- "The same network" is a fixed, small size around an address that the account already used, chosen in the plan and
  written in the guide: small enough that an attacker who rents one address in the same cloud is not inside it by
  chance.
- The noise the owner means is the application's own accounts and the organisation's own administrators. The two
  messages do not prove whose the addresses were: only the owner knows, and the watch never decides it alone.
- The message stays plain text and keeps its pace: one message every ten minutes for each rule, as today.
- A known origin is not silence for ever: if the account stops using a network for longer than the days the rule
  compares with, the network is new again.
- The approval of an origin is kept with the watch's other approvals, and set as they are.
- The "massive tests" the owner asked for are trials of the organisation's own application on Azure: another piece
  of work, with its own specification. Only a person arms such a trial, with a written authorisation.
