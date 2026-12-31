# Feature Specification: The application on Azure, tested from the lab

**Feature Branch**: `010-azure-lab`

**Created**: 2026-12-30

**Status**: Draft

**Input**: User description: "Consider the attacker container we made to simulate a real attacker for the massive tests of the defences. Make similar acceptance tests for the Azure environment. The lab must attack only the server we want to test, here the staging and the production web application of the organisation (their hosts are not written in the repository), to analyse the weak points of the defences and fix them. Production too, with the real workspaces: the tests must be as real as possible. Use Nuclei and GoTestWAF."

It adds to [The watch of Azure](../003-azure-log-watch/spec.md), [Attempts that were refused](../008-refused-attempts/spec.md)
and [Lab test report](../002-lab-test-report/spec.md). It widens what
[RESPONSIBLE_USE.md](../../RESPONSIBLE_USE.md) allows against a server outside the lab: that page changes with this
feature, and a person approves the change.

## Clarifications

### Session 2026-12-30

- Q: Who may launch a test outside the lab? → A: Only the administrators of the watching server: the same people, named
  in the same place. The console keeps no list of its own; it asks the watching server before it goes on.
- Q: How does the console know who the person is? → A: By a sign-in with Microsoft Entra ID, always. A name typed by
  hand, or a user name and a password, is not enough.
- Q: Is the application tested on production too? → A: Yes, staging and production, with the real workspaces.
- Q: Which open-source tools? → A: Nuclei as the scanner and GoTestWAF as the web-firewall tester.
- Q: What are the limits of a trial? → A: On staging at most 10 requests a second and 2000 requests for a trial; on
  production at most 2 a second and 300 for a trial.
- Q: Are attempts on the database's own port part of this? → A: No. Only web requests leave the lab.
- Q: Where do the changes to the project's rules go? → A: In a pull request of their own, before this feature is used
  outside the lab: RESPONSIBLE_USE.md, CLAUDE.md and principle IV of the constitution, approved by a person there. (A
  person first chose the same pull request; the constitution asks that a principle be amended first, in its own change.)
- Q: Is the Entra sign-in built here? → A: No. Specification 005 builds it, in its own work; this feature uses it and
  waits for it.

## Why

The lab proves the defences of a Linux server: an attacker container launches fixed scenarios against `lab-01`, and a
person sees what the toolkit noticed. The watch of Azure has nothing like it. Its rules are proven by unit tests with
answers written by hand, and each run on a real subscription has found faults no test could find.

The application on Azure is tried by strangers every day. The people who run it need to know, before a customer relies
on it, what its defences stop, what they let through, and what the watch of Azure says about each. The only way to know
is to send it the requests an attacker sends, on purpose, and to compare what was sent with what was seen.

### What this does not change

- A person arms every test outside the lab, with the owner's written authorisation. An AI agent that works on this
  repository writes the scenarios and reads the results; it never arms a test, never adds a host to the list of allowed
  targets, and never sends a request to a real server.
- No flood, no test of load, no denial of service, on anything but `lab-01`.
- Nothing is destroyed, encrypted, changed or taken from the application. A test that finds a way in stops at the proof
  that the request was answered: it reads no data through it.
- The console takes no free command, no free target and no free list of checks.
- No MCP tool changes, and no action. The watch of Azure stays read-only.
- Access to a verification programme of a model's maker belongs to the account that holds it. It changes none of the
  rules above.

### Terms

- **Application under test**: a web application on Azure that the organisation owns, named by its host. Here: the
  staging one and the production one.
- **Watching server**: the server where Intrusion Sentinel runs with a watch of Azure that reads the workspace of that
  application. It is not the application.
- **Operator**: the person who arms and launches a trial. They are an administrator of the watching server, as
  [Sign-in to the page](../005-entra-page-sign-in/spec.md) defines one: who holds the role that lets a person sign in to
  that machine as administrator.
- **Written authorisation**: a record, made before the first trial by whoever answers for the application, that says
  which hosts may be tested, with which kinds of test and until when, and that the operators are the administrators of
  the watching server. One record covers the trials inside its dates; it is not asked again for each trial.
- **Trial**: one launch of one scenario against one application under test, by one person, at one time.
- **Check set**: a fixed list of requests kept in the repository: for the scanner, the named checks it may run; for the
  web-firewall tester, the named families of payloads.
- **Expected signal**: the rule of the watch that a scenario should cause, or none.
- **Outcome**: what the comparison says of a trial: `stopped and seen`, `passed and seen`, `stopped, not seen`,
  `passed, not seen`, `not judged`.
- **Mark**: a fixed text carried by every request of a trial, by which the organisation recognises its own tests in its
  logs. It is not used by the watch to stay silent.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A person tries the staging application and reads what the defences did (Priority: P1)

A person who holds the authorisation arms the staging application in the console, starts a scenario, and after the
time Azure takes to deliver its logs reads one line per expected signal: whether the request was stopped, and whether
the watch of Azure saw it.

**Why this priority**: it is the whole path, on the application where a mistake costs least.

**Independent Test**: with staging armed, the scenario of exploring requests ends with an outcome for the rule of
exploring, and the audit log names the host, the person, the scenario and the times.

**Acceptance Scenarios**:

1. **Given** the staging host is in the list of allowed targets and the person confirmed the authorisation, **When**
   they start a scenario, **Then** the requests go to that host only, each with the mark, and the console shows how many
   were sent and how each was answered.
2. **Given** a trial has ended, **When** the watch of Azure has read the logs of that time, **Then** the console shows
   the outcome of each expected signal.
3. **Given** the logs of the trial's time have not reached the workspace within the wait the scenario allows, **When**
   the person asks for the result, **Then** the outcome is `not judged`, with the reason, never `not seen`.
4. **Given** a host that is not in the list, **When** a person tries to arm it, **Then** nothing is sent to it and the
   refusal is written in the audit log.
5. **Given** a person who signed in and is not an administrator of the watching server, **When** they try to arm,
   **Then** they are refused, nothing is sent, and the refusal is written in the audit log with their name.
6. **Given** an operator whose role was taken away on the watching server after arming, **When** they start the next
   trial, **Then** it is refused.
7. **Given** the watching server does not answer, **When** anyone tries to arm or to start a trial, **Then** it is
   refused.

---

### User Story 2 - The scanner and the web-firewall tester, with fixed check sets (Priority: P1)

Next to the hand-written scenarios, the console offers two that use open-source tools a real attacker uses: a scanner
that runs a fixed check set, and a tester that sends known families of payloads to measure what the web firewall stops.

**Why this priority**: hand-written requests show that a rule works; these show what a stranger's tools find.

**Independent Test**: against `lab-01`, the scanner scenario runs only the checks of its set and the tester reports,
per family of payloads, how many were stopped and how many passed.

**Acceptance Scenarios**:

1. **Given** the scanner scenario, **When** it runs, **Then** it uses only the checks named in the repository's check
   set, at the rate the scenario fixes, and no check of a kind the set excludes (load, changing data, reading data
   through a fault, guessing real accounts).
2. **Given** the tester scenario, **When** it ends, **Then** the result says, per family of payloads, how many requests
   were stopped and how many were answered, and which rule of the watch was expected for those that passed.
3. **Given** either tool finds a request that was answered where it should have been stopped, **When** the result is
   shown, **Then** it names the family and the address of the request, and the tool goes no further with it.
4. **Given** the tools' own lists are updated upstream, **When** the lab is rebuilt, **Then** the checks that run are
   still those of the repository's set, at the versions it names.

---

### User Story 3 - The same on production, with more care (Priority: P2)

The person arms the production application. The console asks for more than for staging, sends less, and can be stopped
at once.

**Why this priority**: production is what customers use and what strangers attack; it is also where a test can disturb
real people.

**Independent Test**: arming production without a time window is refused; with one, a trial runs at the production
rate, and the stop button ends it within seconds.

**Acceptance Scenarios**:

1. **Given** a host marked as production in the settings, **When** a person arms it, **Then** the console also asks for
   the window of time the authorisation covers, and refuses a trial outside it.
2. **Given** production is armed, **When** a scenario runs, **Then** it uses the production rate and the production
   check set, which are lower and smaller than staging's.
3. **Given** a trial is running, **When** the person presses stop, **Then** no further request is sent, and the trial is
   recorded as stopped by a person.
4. **Given** the application starts answering with server errors or stops answering during a trial, **When** the
   console sees it, **Then** it stops the trial by itself and says why.
5. **Given** a trial on production ended, **When** the people on duty look at the watch's messages, **Then** each message
   it caused can be told from a stranger's attack by the mark and the times in the audit log.

---

### User Story 4 - A report of the weak points, to fix and try again (Priority: P2)

After a set of trials, the person gets a report: per scenario and per application, what passed, what was not seen, and
how that compares with the previous set.

**Why this priority**: the purpose is to fix the defences, and a fix is proven only by trying again.

**Independent Test**: two sets of trials on staging, the second after a rule of the web firewall was changed, give a
report where the family that passed before is now `stopped and seen`, marked as changed.

**Acceptance Scenarios**:

1. **Given** a set of trials, **When** the report is asked, **Then** it lists first what `passed, not seen`, then what
   `passed and seen`, then what was `stopped, not seen`.
2. **Given** an earlier set for the same application, **When** the report is asked, **Then** each outcome that changed
   is marked, better or worse.
3. **Given** the report, **When** an AI agent reads it through the toolkit, **Then** it holds facts only: no text of a
   payload, no key, and what came from the application's answers is marked as untrusted.

---

### Edge Cases

- The application sits behind a web firewall that bans the attacker's address after the first trial: later trials are
  all stopped. The result says that the address was banned, not that every family was stopped.
- The watch of Azure does not read one of the sources (the logs never reached the workspace): the outcomes that depend
  on it are `not judged`, and the report says which source is missing.
- A stranger attacks the application during a trial: only requests with the mark, from the attacker's address and in
  the trial's time, count for the outcome.
- The watching server watches several workspaces: the person says which watch belongs to the application under test.
- Two people start trials on the same application at once: the second is refused while the first runs.
- The application answers a payload with text that looks like an instruction: it is carried as untrusted text.
- The staging and the production application share a web firewall or a workspace: a trial on staging says so before it
  starts, because production's people will see it.
- A check of the set needs a path the application does not have: it is counted as not applicable, not as stopped.

## Requirements *(mandatory)*

### Functional Requirements

**Who may be tested, and who arms**

- **FR-001**: A trial MUST go only to a host in the list of allowed targets, which is empty by default and which only a
  person changes.
- **FR-002**: The console MUST arm an application under test only for an operator. The operator signs in with
  Microsoft Entra ID, with their own account of the organisation, and the watching server, not the console, says
  whether that person is one of its administrators now. No other way of signing in arms a trial outside the lab: not
  a user name and a password, not a shared key alone. The console MUST hold no list of people of its own, and a name typed by hand MUST NOT be enough.
- **FR-002a**: The check of FR-002 MUST be made again before each trial starts. A person whose role was taken away on
  the watching server MUST be refused at their next trial, and a trial of theirs that is running MUST stop.
- **FR-002b**: When the watching server cannot be asked, or does not say who its administrators are, the console MUST
  refuse to arm and to start. It MUST NOT go on with what it knew before.
- **FR-002c**: The operator MUST confirm that the written authorisation exists and say where it is kept; for a host
  marked as production, also the window of time it covers. The console records this; it does not judge the document.
- **FR-003**: The console MUST prove, before arming, that the person can already read the watch of that application:
  the watching server answers with its own key. The application under test and the watching server are two hosts, and
  the settings join them.
- **FR-004**: Every arming, refusal, start, stop and end MUST be written in the audit log with the host, the operator
  as the watching server named them, the scenario and the times. No key and no payload text is written there.
- **FR-005**: [RESPONSIBLE_USE.md](../../RESPONSIBLE_USE.md), `CLAUDE.md`, principle IV of the constitution, the lab's
  own page and the reference MUST say what is now
  allowed outside the lab and what stays forbidden.

**What is sent**

- **FR-006**: Outside the lab, only requests to the application's web address are sent. No port scan, no attempt on
  SSH, on a VPN or on a database port, no industrial protocol, no Metasploit.
- **FR-007**: The hand-written scenarios for the watch of Azure MUST cover the rules a web request can cause: requests
  refused on several addresses of the application, forms of SQL injection in the address of a request, and SQL
  injection that the web firewall sees.
- **FR-008**: The scanner MUST run only a check set kept in the repository, by name and version. The set MUST exclude
  checks that load the application, change or delete data, read data through a fault, or guess real accounts.
- **FR-009**: The web-firewall tester MUST send only the families of payloads kept in the repository, and MUST only
  measure whether each was stopped.
- **FR-010**: Each scenario MUST have a fixed highest rate and a fixed highest number of requests: at most 10 requests a
  second and 2000 for a trial on staging, at most 2 a second and 300 for a trial on production. A scenario MUST NOT be able to become a flood by a setting of the console.
- **FR-011**: Every request of a trial MUST carry the mark.
- **FR-012**: A person MUST be able to stop a trial at once. The console MUST stop it by itself when the application
  answers with server errors above a fixed share, or stops answering.
- **FR-013**: The two tools MUST be part of the lab's images at fixed versions, and MUST be tried against `lab-01`
  before a person uses them outside.

**What is compared**

- **FR-014**: Each scenario MUST say its expected signal and how long to wait for Azure's logs.
- **FR-015**: The comparison MUST use what was sent (address, times, how each request was answered) and what the watch
  of Azure reported for that time and that address, and give one outcome per expected signal.
- **FR-016**: `not judged` MUST be given when the logs did not arrive in time, when the source is missing, or when the
  attacker's address was banned before the scenario could be told apart.
- **FR-017**: The watch MUST NOT treat a request with the mark differently from any other: the mark is for people.
- **FR-018**: The report MUST be available to a person in the console, with the comparison to the previous set for the
  same application. It MUST also be given to an agent through the toolkit, read-only, once the lab test report of
  specification 002 is in the code; until then it is a file a person may give to an agent.

**In the lab**

- **FR-019**: Every new scenario MUST also run against `lab-01`, where an agent may launch it, so that the scenario
  itself is tested without a real server.

### Key Entities

- **Application under test**: its host, whether it is production, the watching server and the watch that read it.
- **Operator**: the person the watching server named as one of its administrators at the time of the trial.
- **Authorisation record**: where the written authorisation is kept, for which host, for which window of time; kept in
  the audit log.
- **Check set**: the named checks or families, their versions, the rate and the highest number of requests, one for
  staging and one for production.
- **Trial**: the scenario, the application, the person, the times, the requests sent and how each was answered.
- **Outcome** and **report**: as in the terms above.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: A person completes a first trial on staging, from an empty list of targets to an outcome, in under
  30 minutes, most of it the wait for Azure's logs.
- **SC-002**: Each of the three rules a web request can cause has a scenario that gives `seen` on staging.
- **SC-003**: For every family of payloads of the tester, the report says how many requests were stopped and how many
  passed.
- **SC-009**: No trial outside the lab starts for a person who is not, at that moment, an administrator of the watching
  server; a change of role there is followed at the next trial, with nothing to change in the lab.
- **SC-004**: No request of any trial goes to a host outside the list of allowed targets; the audit log shows every
  trial.
- **SC-005**: A trial on production never sends more than its fixed number of requests, and a stop takes effect within
  10 seconds.
- **SC-006**: After a fix, a second set of trials shows in the report which outcomes changed.
- **SC-007**: No outcome is given as `not seen` when the logs were only late.
- **SC-008**: Every new scenario passes against `lab-01` before its first use outside the lab.

## Assumptions

- The organisation owns both applications, their subscription and their workspaces, and a person with the right to do
  so writes the authorisation. The cloud provider's own rules for testing one's resources are followed: they forbid
  denial of service.
- The watching server already runs a watch for each of the two applications, with its page and its key.
- The Entra sign-in of [Sign-in to the page](../005-entra-page-sign-in/spec.md) is in use on the watching server: this
  feature needs it to know who an administrator is. Without it no trial outside the lab can be armed.
- The lab's attacker reaches the internet only for an armed target, as it does today for the web scenarios.
- The six rules that a web request from outside cannot cause (calls to a host or a database that is not approved,
  changes of configuration, alerts of the security service, a new or a refused database login) are **not** tested here.
- Attempts on the database's own port from the lab are not part of this feature: they would widen the rule that only web
  requests leave the lab, and need their own decision.
- A scenario of exploring needs addresses of the application that refuse a stranger. They are found in what the
  application shows to anyone, not in its source.
- "Massive" means many scenarios and many checks, each within its limit. It does not mean load.
- A model that reads the report is told nothing an attacker could use against another server: the report holds no
  payload.
