# Feature Specification: Azure log watch

**Feature Branch**: `feat/azure-log-watch`

**Created**: 2026-12-28

**Status**: Draft

**Input**: User description: "Integrate the logs of Azure (web application firewall, API and AI calls, Defender, SQL audit) in a loop, so that the MCP server, and the AI that reads it, notice an attack in time. Update the README and the website, and explain how to connect Sentinel to Azure."

## Why

The toolkit reads the logs of a Linux server. An application on Azure can be attacked with no trace on any Linux server: an AI
endpoint redirected to the attacker's host, SQL injection against an API, a database login from a new place. The signs are in
Azure's logs, where nobody may be looking. See [the guide](../../docs/cloud-ai-attacks.md).

### Terms

- **Workspace**: the one place in Azure where the customer collects the logs.
- **Source**: one kind of log in the workspace: application telemetry, Defender alerts, SQL audit, web firewall.
- **Signal**: something a fixed rule recognised in a source.
- **Approved host**: a host the customer listed, by its exact name, as one the application may call.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A person is warned in time (Priority: P1)

The application starts to send its AI traffic to a host that nobody approved. A person gets a message on the phone without
opening any portal and without an AI being involved.

**Why this priority**: it is the need. An alert that stays in a portal warns nobody.

**Independent Test**: give the watch a stored answer of the workspace with a call to an unapproved host; one message leaves.

**Acceptance Scenarios**:

1. **Given** a call to a host that is not approved, **When** its log reaches the workspace, **Then** a message leaves at the next
   reading, names the host in a form that cannot be clicked, and is not repeated for 24 hours.
2. **Given** a high severity Defender alert, **When** it reaches the workspace, **Then** a message leaves.
3. **Given** a log that arrives hours late, **When** it reaches the workspace, **Then** it is still judged.
4. **Given** many signals of one rule, **When** another rule finds something, **Then** the second message is not held back.
5. **Given** the message cannot be sent, **When** the next reading comes, **Then** it is tried again.

---

### User Story 2 - Silence is not calm (Priority: P1)

The logs stop arriving, or the permission is removed. The person is told, and no answer says that all is well.

**Independent Test**: make a source fail, then make it stale; check the message and the answer.

**Acceptance Scenarios**:

1. **Given** a source that cannot be read for 10 minutes, **Then** a message says so, with the reason.
2. **Given** a source that should always have data and has had none for the configured time, **Then** a message says so.
3. **Given** either case, **When** the AI asks, **Then** the answer shows the source as unreadable or silent.

---

### User Story 3 - The AI explains what happened (Priority: P2)

The AI asks the server what was found in Azure and explains it.

**Independent Test**: call the tool; check signals, state of the sources, and which fields are untrusted.

**Acceptance Scenarios**:

1. **Given** signals were found, **When** the AI asks, **Then** it gets each one with its rule, severity, times, count and what a
   person should check, and the names of the fields an attacker may have written.
2. **Given** a server that is not configured for Azure, **Then** the AI is not offered this tool.

---

### User Story 4 - An administrator connects it and checks it (Priority: P2)

**Independent Test**: run the check with each kind of failure and read what it says.

**Acceptance Scenarios**:

1. **Given** a new configuration, **When** the administrator runs the check, **Then** each source is read once and reported as
   readable, empty or failed with the reason, and no message is sent.
2. **Given** no approved hosts yet, **When** the administrator runs the check, **Then** it lists the hosts the application calls, as
   material for the list.

### Edge Cases

- **The service was stopped.** At restart it looks back to the last good reading, at most 24 hours.
- **The answer is partial or cut.** The source is marked, never shown as complete.
- **One table does not exist.** Only that source fails; the others go on.
- **The attacker chooses the text** (a host, a program's name, a request). It is cleaned, marked untrusted, and never used as an
  instruction or in a query.
- **The attacker was already inside** when SQL auditing began to be watched. Their logins count as known, unless the administrator
  gives a date they trust.

## Requirements *(mandatory)*

- **FR-001**: The watch MUST read the workspace by itself at a fixed interval, one minute by default.
- **FR-002**: Its access MUST be read-only. It MUST NOT change anything in Azure, and MUST offer no action, proposal or ban.
- **FR-003**: It MUST recognise: calls to a host not approved; unencrypted calls; calls to internal addresses or to the cloud's
  metadata service; connections to a database not approved; too many configuration changes in an hour; serious Defender alerts; a
  database login from a new combination of account, address and program; SQL injection seen by the web firewall.
- **FR-004**: An approved host MUST be an exact name. A wildcard MUST be refused at start.
- **FR-005**: Records MUST be chosen by the time they arrive, not by the time they were written.
- **FR-006**: Alerts MUST NOT depend on an AI. The same signal MUST NOT be repeated within 24 hours. One rule MUST NOT hold back
  another.
- **FR-007**: A source that is unreadable, silent or not read completely MUST cause an alert and MUST be visible in the answer.
- **FR-008**: The answer MUST mark the fields that can carry an attacker's text. A message MUST contain no clickable link from a log.
- **FR-009**: Credentials MUST never be in the code, a log, an answer or a command line. A credential without a secret MUST be possible
  and be the default.
- **FR-010**: Each source MUST be possible to switch off.
- **FR-011**: An administrator MUST be able to check the connection without sending alerts.
- **FR-012**: The servers that do not use Azure MUST NOT change behaviour and MUST NOT offer the new tool.
- **FR-013**: The documentation MUST say how to connect Azure, what is not detected, and how long the logs take to arrive.

### Key Entities

- **Source state**: ok, silent, unreadable, incomplete or without a recent reading; last reading, last data, reason.
- **Signal**: rule, severity, subject, first and last time, count, details, what to check.

## Success Criteria *(mandatory)*

- **SC-001**: A signal causes a message within two minutes of its log reaching the workspace, or ten
  when the same rule has just sent one (six for a database login).
- **SC-002**: In every tested failure of a source, no answer presents that source as healthy.
- **SC-003**: No signal is lost across a stop shorter than 24 hours.
- **SC-004**: An administrator with the rights in Azure connects it in under an hour with the guide.
- **SC-005**: The rules are confirmed on real, anonymised data of a workspace before the feature stops being called experimental.

## Assumptions

- The person who asked approved the feature and a new read-only tool on 2026-12-28 by asking to go on with the list of changes.
- It runs as a separate instance: an answer never mixes a Linux server with a cloud application.
- Azure takes minutes to deliver a log (usually 3 to 10). The watch cannot be faster than that.
- The alerts use the Telegram configuration the toolkit already has.
- If the machine that runs the watch dies, nobody is told. That needs an outside check, and the guide says so.

## Out of Scope

- Blocking anything in Azure. The web firewall and the closed network do that.
- Azure Front Door's firewall, API Management's logs, other clouds, sovereign Azure clouds.
- The monitoring page.
