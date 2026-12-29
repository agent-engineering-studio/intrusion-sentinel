# Feature Specification: Azure-only mode

**Feature Branch**: `004-azure-only-mode`

**Created**: 2026-12-29

**Status**: Draft

**Input**: User description: "Azure-only deployment for customers: alerts on Microsoft Teams and Microsoft-only sources for the map and the investigation."

It builds on [Azure log watch](../003-azure-log-watch/spec.md), which it does not change.

## Why

Intrusion Sentinel now runs on a virtual machine in Azure and watches an application there. An organisation that runs it
for its customers inside Azure must be able to tell them: **nothing leaves Microsoft's services**. Today that is not true.
The alerts go to Telegram. An investigation asks a public registry and, with keys, three reputation services. The map asks
an outside service where the server is, and takes the places of the addresses from a file that another company publishes.

What leaves is never the customer's data: it is the attacker's address, or the text of an alert. But an alert names hosts,
accounts and addresses, and a list of the addresses someone looks up says what they are investigating. A customer may ask
that none of it goes to a company it has no contract with.

### Terms

- **Outside service**: a service on the internet that is not run by Microsoft.
- **Azure-only mode**: one setting. When it is on, the server calls no outside service.
- **Alert channel**: where the alerts are sent. Today: Telegram. New: a channel of Microsoft Teams.
- **Dossier**: the answer of an investigation of one address: where it is, who owns it, what is known about it.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - The alerts arrive in Teams (Priority: P1)

A team that works in Microsoft Teams receives the alerts of Intrusion Sentinel in a channel of its own, next to its other
work. Nobody installs another app, and the text of the alerts stays in the organisation's own Microsoft 365.

**Why this priority**: without a channel nobody is warned, and a watch that warns nobody is the failure the project exists
to prevent. It is also useful alone, to anyone who prefers Teams, with or without the Azure-only mode.

**Independent Test**: set a Teams channel, send the test message, and see it in the channel; then give the watch a stored
signal and see one alert arrive.

**Acceptance Scenarios**:

1. **Given** a Teams channel set by a person, **When** a rule raises an alert, **Then** one message arrives in that channel,
   with the same content as the Telegram message, and hosts and addresses in a form that cannot be clicked.
2. **Given** a Teams channel set by a person, **When** the person asks for a test message, **Then** it arrives, or the
   command says why it did not, without printing the channel's secret address.
3. **Given** no channel of any kind, **When** the server starts, **Then** its log says that the alerts are off and that
   nobody will be warned.
4. **Given** Telegram and Teams both set, and the Azure-only mode off, **When** an alert is raised, **Then** it goes to both.
5. **Given** several watches on one machine, each with its own name, **When** they write to the same Teams channel,
   **Then** each message says which watch is speaking.
6. **Given** Teams is the only channel and does not take a message, **When** the next reading comes, **Then** the message
   is tried again and the failure is logged once for the whole streak, without the secret address.
7. **Given** two channels, **When** one starts to refuse the alerts while the other takes them, **Then** the refusal is
   logged once for the streak and one short notice is sent through the channel that works, so that a person learns
   that the other is silent.

---

### User Story 2 - One setting, and nothing goes outside (Priority: P1)

A person who installs Intrusion Sentinel for a customer turns the Azure-only mode on. From then on the server refuses every
call to an outside service, and says so where a person looks: at start-up and in the connection check. The person can show
the customer that line.

**Why this priority**: it is the promise the customer asks for. Without the refusal, "we only use Azure" depends on nobody
ever setting a key by mistake.

**Independent Test**: turn the mode on, leave a Telegram bot and a reputation key set, and check that no call leaves for
them and that the server says which ones it refused.

**Acceptance Scenarios**:

1. **Given** the mode on, **When** the server starts, **Then** its log says that the mode is on and lists what is refused
   because of it.
2. **Given** the mode on and a Telegram bot set, **When** an alert is raised, **Then** nothing is sent to Telegram; if no
   Teams channel is set, the log says that the alerts are off.
3. **Given** the mode on and keys of reputation services set, **When** a dossier is asked, **Then** none of those services
   is called and the dossier says that they are off because of the mode.
4. **Given** the mode on, **When** a person asks for an action that needs an outside service, such as a report to an
   abuse database, **Then** it is refused with a reason that names the mode, and nothing is sent.
5. **Given** the mode on, **When** a person runs the update of the place file, **Then** it downloads nothing and says why.
6. **Given** the mode off, **When** the server runs, **Then** everything works as before this feature.

---

### User Story 3 - The map without an outside service (Priority: P2)

With the mode on, the map still shows where an address is and where the server is. The places come from Microsoft: the
addresses from the customer's own log workspace, the server from what Azure knows about the machine.

**Why this priority**: the map is what people look at first, but the alerts and the refusal matter more: a map without
places is poorer, not unsafe.

**Independent Test**: turn the mode on, give the server a stored answer of the workspace for one documentation address, and
see its country, city and coordinates in the answer, with the name of the source.

**Acceptance Scenarios**:

1. **Given** the mode on and a workspace the machine may read, **When** an address is shown, **Then** its country, city and
   coordinates come from the workspace, and the answer says so.
2. **Given** the mode on, **When** the map is opened, **Then** the server's own marker is at its Azure region, and no
   outside service was asked.
3. **Given** the mode on and no workspace, or one that does not answer, **When** an address is shown, **Then** it has no
   place, the answer says why, and nothing else is asked.
4. **Given** an address that is private, reserved or of documentation, **When** it is shown, **Then** no place is asked
   for it.

---

### User Story 4 - The dossier from Microsoft's own intelligence (Priority: P3)

With the mode on, a dossier still says who an address is registered to and whether it is known as hostile, when the
organisation has the Microsoft licence that includes this. When it has not, the dossier says which parts are missing and
why.

**Why this priority**: it needs a licence and a permission that not every customer has, and one point is not verified yet
(see Assumptions). The dossier is still useful without it: it keeps everything that comes from the logs.

**Independent Test**: give the server a stored answer of Microsoft's service for one documentation address and see the
owner and the reputation in the dossier; then a refused answer, and see the dossier say that the permission is missing.

**Acceptance Scenarios**:

1. **Given** the mode on, the licence and the permission, **When** a dossier is asked, **Then** it has the registration
   and the reputation, each with its source and the time it was read.
2. **Given** the mode on and no permission, **When** a dossier is asked, **Then** it says that the registration and the
   reputation are not available and what a person must give, and it asks no outside service.
3. **Given** an answer of the service that contains text, **When** it is put in the dossier, **Then** it is marked as
   untrusted and is never treated as an instruction.

---

### Edge Cases

- The mode is on and nobody set a Teams channel: the alerts are off. The server must say it loudly, at start-up and in the
  check, because the person may believe that Telegram is still working.
- The secret address of the Teams channel is wrong, expired, or the workflow was deleted: the test message and the log say
  that Teams refused, never the address.
- A person pastes an address that is not Microsoft's as the Teams channel: it is refused when it is set, not at the first
  alert.
- An alert is longer than Teams accepts: it is shortened in a way that keeps the level, the rule and the host.
- The hourly cap of the alerts counts the messages, as today: every channel that is on receives the same ones.
- With two channels on, a message that one channel took is not sent again because the other refused it: it would be
  repeated in the first. The refusal is logged.
- The workspace answers slowly: the map shows the address without a place and does not wait.
- Many addresses at once: the places are asked together, and an address already asked is not asked again for a time.
- A person turns the mode off again: the outside services set before work again, with no other change.
- A reverse name is asked from the machine's own resolver, which on an Azure machine is Azure's: it stays allowed.

## Requirements *(mandatory)*

### Functional Requirements

**Alerts on Teams**

- **FR-001**: A person MUST be able to set a Teams channel as an alert channel with the same command that sets Telegram,
  and to remove it.
- **FR-002**: The secret address of the Teams channel MUST be stored like the Telegram token: readable only by the service,
  never printed, never logged, never returned by a tool or a page.
- **FR-003**: The server MUST accept as a Teams channel only an address that belongs to Microsoft's services for Teams
  workflows, and refuse any other when it is set.
- **FR-004**: Every alert that goes to Telegram today MUST be able to go to Teams, with the same content, the same levels,
  the same hourly cap and the same rule that hosts and addresses cannot be clicked.
- **FR-005**: A person MUST be able to send a test message to each channel and learn whether it arrived.
- **FR-006**: At start-up the server MUST log which alert channels are on, or that none is and nobody will be warned.
- **FR-007**: With more than one channel on, an alert MUST go to each; a failure of one MUST NOT stop the others.
- **FR-008**: Text taken from a log MUST reach Teams as plain text: it MUST NOT become a link, a mention, a button or any
  formatting that Teams acts on.

**The mode**

- **FR-009**: One setting MUST turn the Azure-only mode on and off. It is off unless a person turns it on.
- **FR-010**: With the mode on, the server MUST NOT call any outside service: the Telegram service, the public registry,
  the reputation services, the services that locate the server, the download of the place file, the abuse database.
- **FR-011**: The refusal MUST hold even when a key or a token of an outside service is set.
- **FR-012**: At start-up and in the connection check the server MUST say that the mode is on and list what it refuses
  because of it.
- **FR-013**: An action that needs an outside service MUST be refused with a reason that names the mode. No new action and
  no new writing tool is added.
- **FR-014**: With the mode off, the behaviour MUST be the one before this feature.

**The map**

- **FR-015**: With the mode on, the country, city and coordinates of an address MUST come from the customer's log
  workspace, and the answer MUST name that source.
- **FR-016**: With the mode on, the server's own place MUST come from what Azure says about the machine.
- **FR-017**: When a place cannot be had, the address MUST be shown without one, with the reason, and no other source
  MUST be asked.
- **FR-018**: No place MUST be asked for private, reserved or documentation addresses.
- **FR-019**: With the mode on, the server MAY still read a place file that a person put on the machine, only to say who
  owns the network of an address. Reading it sends nothing outside. The answer MUST name the file's publisher as the
  source, so that nobody takes it for Microsoft's data. The server never downloads the file itself in this mode (FR-010).

**The dossier**

- **FR-020**: With the mode on, the registration and the reputation of an address MUST come only from Microsoft's threat
  intelligence, when the machine's identity may read it.
- **FR-021**: When it may not, the dossier MUST say which parts are missing and what a person must give. It MUST NOT fall
  back to an outside service.
- **FR-022**: Everything read from that service MUST be marked as untrusted in the dossier, with its source and the time.
- **FR-023**: The server MUST NOT give itself the permission. A person gives it, and the guide says how.

**For the person who installs**

- **FR-024**: The guide MUST say, in one table, what leaves the machine with the mode off and with it on.
- **FR-025**: The guide MUST say how to make the Teams channel and its secret address, and what a customer loses with the
  mode on.

### Key Entities

- **Alert channel**: its kind (Telegram or Teams), its secret, whether it is on.
- **Azure-only mode**: on or off; the list of what it refuses.
- **Place of an address**: country, city, coordinates, the source that gave them, when.
- **Dossier part**: registration or reputation, its source, its time, or the reason why it is missing.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: A person sets a Teams channel and sees the test message in it in under five minutes, following the guide.
- **SC-002**: With the mode on, in a full day of running with every outside key and token set, the server makes zero
  calls to an outside service.
- **SC-003**: With the mode on, a person can read in one line of the start-up log, and in one line of the connection
  check, that the mode is on.
- **SC-004**: Every alert that reached Telegram in the tests also reaches Teams with the same level, rule and subject.
- **SC-005**: With the mode on and a workspace that answers, at least nine public addresses in ten shown on the map have a
  country.
- **SC-006**: With the mode off, every test that passed before this feature still passes, unchanged.
- **SC-007**: In no log line, tool answer or page does the secret address of the Teams channel appear.

## Assumptions

- The Teams channel is reached through the workflow that Microsoft offers to post a message when a web request arrives.
  The older Teams connectors are retired and are not supported.
- The customer already has a log workspace that the machine's identity may read: the one of the `azure` mode. The watch of
  the machine itself uses the same workspace for the places when the mode is on.
- Microsoft's places for an address come from the same public data many others use. They are those of the network, often
  a datacenter, never of a person. The mode changes who is asked, not how precise the answer is.
- Microsoft's threat intelligence needs a licence that includes it, and a permission that a person gives to the machine's
  identity. **Not verified yet:** that it gives the registration of an address, and not only of a domain. The plan must
  check it on Microsoft's documentation; if it does not, the registration is left out with the mode on and the dossier
  says so.
- The machine's own name resolver stays allowed with the mode on: on an Azure machine it is Azure's.
- Microsoft's own services count as inside: Azure, Microsoft 365 and Microsoft Graph.
- Downloading the package and the system's updates is outside this feature: the mode is about what the running server
  calls, not about how the machine is installed.
- No customer's or tenant's name is written in the repository.
- The mode is one setting for the whole machine: the watch of the machine itself and every watch of a workspace obey
  it. No single watch can be left outside by mistake.
- With more than one workspace on a machine, the places are asked from the first one, the one of the `azure` mode
  without a name.

## Clarifications

### Session 2026-12-29

- Q: With the mode on, may the server still read a place file that is already on the machine to say who owns the
  network? → A: Yes, if a person put it there. No call leaves; the answer says that the data is the publisher's, not
  Microsoft's (FR-019).
