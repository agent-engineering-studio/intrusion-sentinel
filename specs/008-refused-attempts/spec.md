# Feature Specification: Attempts that were refused, in the watch of Azure

**Feature Branch**: `008-refused-attempts`

**Created**: 2026-12-30

**Status**: Approved by a person on 2026-12-30

**Input**: User description: "We must cover everything. A report of the last two days shows database logins refused by the hundred, requests that explore the application with identifiers of several tenants, and SQL injection tried on the public functions. I want Intrusion Sentinel to watch all of it."

It adds to [The watch of Azure](../003-azure-log-watch/spec.md), which it does not change.

## Why

The watch of Azure reports what an attacker **obtained**: the application calling a host that is not approved, a
database login that **succeeded** from a new address, a firewall alert. It says nothing while the attacker is still
**trying**.

A person who compared it with two days of logs of an application under attack found three things it would not have
reported, with every source connected:

1. **Database logins refused**: more than a hundred in three hours, with one account name, from a dozen addresses. The
   rule of the database reads only the logins that succeeded.
2. **Requests that explore**: from one place, dozens of requests to protected functions, each with a different pair of
   identifiers, nearly all refused. A few were answered. Those few are what matters, and nothing pointed at them.
3. **Injection tried in the address of a request**, on functions anybody can call. The rule for injection reads the
   firewall's log: an application without that firewall has no rule.

The attempts are the early warning. An organisation that sees them the same evening changes a password, closes a rule,
asks who owns the function that answered. One that sees them in a report two days later can only count them.

### What this does not change

- Everything stays read-only: no new tool that writes, no new action, no change to who decides what.
- The rules that exist keep their names, their thresholds and their messages.
- Nothing is sent to a service outside Azure, and no address that appears in a log is contacted.
- The map of the page is not part of this: it shows the attacks on the machine itself. A map of the attackers of the
  application on Azure is the rest of [Azure-only mode](../004-azure-only-mode/spec.md).

### Terms

- **Refused**: answered with a refusal. For a database, a login that failed or that the server's firewall stopped. For
  the application, a request answered *unauthorised* or *forbidden*.
- **Place**: where a request to the application came from, as its log says. The address, when the log holds it. When the
  log hides the address, the country and the city that the log gives in its place.
- **Protected function**: a function of the application that answers *unauthorised* or *forbidden* to who may not use
  it.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Someone is trying the database's door (Priority: P1)

The person on call gets one message when an address, or a few together, try to sign in to a database again and again
and are refused. The message names the server, the account names tried, how many addresses, how many attempts, and
whether **any** login from those addresses succeeded.

**Why this priority**: it is the attempt that comes before the theft of data, it leaves a clear trace, and today it
passes in silence.

**Independent Test**: with an audit log that holds 84 refused logins to one server from nine addresses in three hours,
the watch gives one signal for that server, with the nine addresses and the account name. With three refused logins
from one address of the team, it gives none.

**Acceptance Scenarios**:

1. **Given** refused logins to one database server above the threshold within one hour, **When** the watch reads the
   audit, **Then** it gives one signal for that server with the number of attempts, the number of addresses, up to ten
   addresses, the account names tried and the programs' names.
2. **Given** refused logins below the threshold, **When** the watch reads, **Then** it gives no signal.
3. **Given** an address with refused logins and, in the same reading, a login that succeeded from the same address,
   **When** the watch reads, **Then** the signal says so and its level is the highest.
4. **Given** the same server tried again in the next reading, **When** the watch reads, **Then** the signal is the same
   one, updated, and the message is not sent again within a day.
5. **Given** the audit is not sent to the workspace, **When** the watch reads, **Then** it says that the source cannot
   be read, as it does today, and gives no false signal.

---

### User Story 2 - Someone explores the protected functions (Priority: P1)

The person on call gets one message when, from one place, many requests to protected functions are refused within one
hour. The message says how many were refused, on how many different addresses of the application, and **how many
requests from the same place were answered**, with the functions that answered.

**Why this priority**: the refused requests show that the isolation held. The answered ones, from the same place in the
same hour, are the ones a person must look at first, and no other rule points at them.

**Independent Test**: with a log of requests where one place has 25 refused requests on 13 different addresses and 4
answered ones on one function, the watch gives one signal for that place, with 25, 13, 4 and the name of that function.
With 25 refused requests from one place on one address only, which is a user with an expired session, it gives none.

**Acceptance Scenarios**:

1. **Given** refused requests from one place above the threshold, on at least five different addresses of the
   application, within one hour, **When** the watch reads the requests, **Then** it gives one signal for that place.
2. **Given** such a place, and requests from it to protected functions that were answered in the same hour, **When**
   the watch reads, **Then** the signal names up to five of those functions, says how many were answered, and its level
   is high.
3. **Given** such a place and no answered request, **When** the watch reads, **Then** the signal's level is medium and
   says that all were refused.
4. **Given** refused requests on fewer than five different addresses, **When** the watch reads, **Then** it gives no
   signal: it is a client that repeats one call.
5. **Given** a log that hides the address of who calls, **When** the watch reads, **Then** the place is the country and
   the city, and the signal says that the address is hidden and which log would show it.

---

### User Story 3 - Someone tries injection in the address of a request (Priority: P2)

The person on call gets one message when requests to the application carry, in their address, a fragment that is used
for SQL injection. The message says from which place, on which functions, how many, how many were answered, and whether
any took unusually long: a request made to wait is how a blind injection is recognised.

**Why this priority**: it covers an application that has no firewall in front. It comes after the first two because a
fragment in an address is common noise on the internet, and most of it does nothing.

**Independent Test**: with a log of 224 requests from one place, 16 of them with a fragment such as `' OR '1'='1` or
`WAITFOR DELAY` in the address, none longer than half a second, the watch gives one signal with 16, the functions, and
"none was slow". With a request whose address holds the word `select` in a normal sentence, it gives none.

**Acceptance Scenarios**:

1. **Given** requests whose address matches one of the fixed patterns, **When** the watch reads, **Then** it gives one
   signal for each place, with the number of requests, up to five functions, and how many were answered.
2. **Given** one of those requests carries a form that makes the database wait, and lasted longer than five seconds,
   **When** the watch reads, **Then** the signal says that a request was made to wait and its level is high.
3. **Given** none was made to wait, none was answered and none got a server error, **When** the watch reads, **Then**
   the level is low.
4. **Given** an address that holds a common word without the form of an injection, **When** the watch reads, **Then**
   it gives no signal.
5. **Given** the fragment, **When** it is shown in a message or in an answer, **Then** it is cut to a fixed length,
   cleaned of control characters, and never becomes part of a query or of a command.

---

### Edge Cases

- **A scanner that asks for pages that do not exist.** Thousands of requests answered *not found* are not a signal of
  this feature. They reach nothing, and they would hide the rest. Only a refusal by a protected function counts.
- **The team's own tests.** A person who tests the application from the office makes the same refused requests. The
  feature cannot tell. The message says what to check, and a place can be named as known: its requests are then not
  reported by user story 2. Naming a place as known is a decision of a person, written in the settings.
- **A place that is a country.** When the log hides the address, two attackers in one city are one place, and one
  attacker who changes city is two. The signal says that the address is hidden.
- **Many places at once.** The watch reports at most ten places in one message, the ones with the most requests, and
  says how many more there are.
- **An answer cut by its size.** As today: the reading is marked as cut and the watch is not healthy until a reading is
  complete.
- **A log that arrives late.** Rows are chosen by when they reached the workspace, as today.
- **Text chosen by the attacker.** Account names, programs' names, addresses of requests are text an attacker wrote.
  They are shown cleaned and cut, as data. None is read as an instruction, and none is placed in a query.
- **An application that answers *forbidden* to everyone.** A function that refuses by design, called by many normal
  users, would be reported from every place. The threshold counts different addresses of the application for this
  reason; the settings can raise it.

## Requirements *(mandatory)*

### Functional Requirements

**Refused database logins**

- **FR-001**: The watch MUST read, from the database audit, the logins that were refused: failed, or stopped by the
  server's firewall.
- **FR-002**: The watch MUST give one signal for each database server whose refused logins within one hour are above a
  threshold. The default is 10.
- **FR-003**: That signal MUST carry the number of attempts, the number of addresses, up to ten addresses, the account
  names tried and the names of the programs.
- **FR-004**: That signal MUST say whether a login succeeded, in the same reading, from one of those addresses. With
  one, its level MUST be critical; without, high.
- **FR-005**: Three or fewer refused logins from one address MUST NOT give a signal by themselves: a person who
  mistypes a password is not an attack.

**Requests that explore**

- **FR-006**: The watch MUST read, from the application's log of requests, the requests answered *unauthorised* or
  *forbidden*.
- **FR-007**: The watch MUST give one signal for each place whose refused requests within one hour are above a
  threshold, on at least a minimum number of different addresses of the application. The defaults are 20 and 5.
- **FR-008**: That signal MUST carry how many requests from the same place, to the same functions, were answered in
  the same reading, and up to five names of the functions that answered. With at least one, its level MUST be high;
  without, medium. Where the log hides the address the place is a city and the answers can be other people's: there the
  level MUST be high only when the refusals are more than the answers, and the message MUST say that the place is a city.
- **FR-009**: A person MUST be able to name places as known in the settings. The requests of a known place MUST NOT
  give this signal. The list is empty by default. A place named by country and city, where the log hides the address, is
  everyone there: it MUST still give the signal when something answered.
- **FR-010**: When the log hides the address of who calls, the signal MUST say so, and MUST name the place by country
  and city.

**Injection in the address of a request**

- **FR-011**: The watch MUST recognise, in the address of a request, a fixed list of patterns of SQL injection. The
  list is part of the program: it is not read from a log and a person does not edit it.
- **FR-012**: The watch MUST give one signal for each place with such requests, with the number, up to five functions,
  how many were answered, and whether one was slow. Fewer than three requests from a place, none answered and none slow,
  MUST NOT give a signal: anybody can send one, and it would let a stranger fill the messages.
- **FR-013**: A request is made to wait when it carries a form that makes the database wait and lasted longer than five
  seconds: a function that is slow by itself says nothing. With one the level MUST be high; with an answered one, or
  one that got a server error, medium; otherwise low.
- **FR-014**: A request whose address holds a word of the SQL language without the form of an injection MUST NOT give a
  signal.

**For all three**

- **FR-015**: Each rule MUST have a name, a level, and a sentence that says what to check, as the rules that exist.
- **FR-016**: Each rule MUST follow the limits of the messages that exist: at most one message every ten minutes for a
  rule, at most ten names, the same thing named at most once a day.
- **FR-017**: The rules of user stories 2 and 3 belong to the source that reads the application's log; the rule of
  user story 1 to the source that reads the database audit. A source that is off, or that cannot be read, MUST be said
  as today, and MUST NOT give a signal.
- **FR-018**: A person MUST be able to switch each of the three rules off in the settings, and MUST see in the answer
  which rules are off.
- **FR-019**: Text taken from a log MUST be cleaned and cut before it is shown, and MUST NOT become part of a query.
  Addresses and host names in a message MUST be written so that a program does not turn them into a link.
- **FR-020**: Every query MUST be tested on the emulator the project uses for the queries of Azure, with rows that
  hold documentation addresses only.
- **FR-021**: The check of the setup (`azure check`) MUST read the new queries once, as it reads the others, and MUST
  say for each whether it answered.
- **FR-022**: The reference and the guide of Azure MUST describe the three rules, their settings and their limits.

### Key Entities

- **Refused logins to a server**: the server, the hour, the attempts, the addresses, the account names, the programs,
  whether one succeeded.
- **Exploring place**: the place, whether its address is hidden, the refused requests, the different addresses of the
  application, the answered requests and their functions.
- **Injection attempt**: the place, the requests, the functions, the answered ones, whether one was slow, one example
  of the fragment, cleaned and cut.
- **Known place**: a place a person named in the settings as their own.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: With the logs of the two days that started this feature, rewritten with documentation addresses, the
  watch gives the three signals: the refused logins to each server, the exploring place with its answered requests, the
  injection attempts.
- **SC-002**: With one week of logs of an application that is not under attack, the three rules together give no more
  than one signal a day.
- **SC-003**: A person on call reads, in one message and without opening a log, which function answered to the place
  that was exploring.
- **SC-004**: From the first refused attempt above a threshold to the message, no more than ten minutes pass when the
  logs arrive in time.
- **SC-005**: No text taken from a log appears in a query, in any test.

## Assumptions

- The database audit, when it is sent to the workspace, holds the refused logins too, with the address of the client.
  It was seen in one real workspace; it is not yet verified that the logins stopped by the server's firewall are always
  there.
- The application's log of requests holds the answer's code, the duration, the address of the request, and the country
  and the city of who called. It often hides the address.
- The thresholds are first values, chosen from one real case. They are settings.
- A second workspace, which holds the audit, is watched by its own watch: that is what the
  [guided setup](../007-azure-guided-setup/spec.md) does.
- "One week of an application that is not under attack" (SC-002) can be checked only on real logs, by a person, after
  the release.
