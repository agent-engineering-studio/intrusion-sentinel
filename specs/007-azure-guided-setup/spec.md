# Feature Specification: A complete, guided setup on Azure

**Feature Branch**: `specs-005-006`

**Created**: 2026-12-29

**Status**: Draft

**Input**: User description: "I had to use an AI assistant a lot to install Sentinel on Azure: the approved domains, the administrators, Entra ID and the rest. The install must be complete with these."

It builds on [Azure log watch](../003-azure-log-watch/spec.md) and [Azure-only mode](../004-azure-only-mode/spec.md).

## Why

The first real install on Azure took a day, and most of it was not in the guide. A person had to be told, step by step:
which of two subscriptions a command wanted; that a *Contributor* cannot give roles; how to write the settings file by
hand, one line for each approved host, numbered without a gap; how to make three keys and check that they were stored
right; that pasting into the browser's terminal loses characters; that reading a log needs `sudo`. Each step was small.
Together they need an expert next to the person, and a mistake in any of them leaves the watch off without saying so.

The install must carry that knowledge itself. A person who knows Azure but has never seen Intrusion Sentinel answers
questions, and at the end the watch is running, the alerts arrive, and the right people can enter.

### Terms

- **The first part**: what a person runs on their own computer, signed in to Azure: it creates the machine.
- **The second part**: what a person runs on the machine: it sets Intrusion Sentinel up.
- **Approved host**: a host the watched application may call, by its exact name.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - The second part asks, checks and finishes (Priority: P1)

A person opens a terminal on a new machine and runs one command. It asks which workspace to watch and under which name,
makes the keys and shows each once, checks that the machine can read the logs, shows the hosts the application called
and lets the person approve them, sets the alert channel, starts the watch, and ends with a short report: what is on,
what is off, and what is still to do.

**Why this priority**: it replaces the longest and most fragile part of the day. It is useful even when the machine was
created by hand.

**Independent Test**: on a machine with stored answers of the workspace, run the command with prepared answers; at the
end the settings file is complete, the watch starts, and the report matches.

**Acceptance Scenarios**:

1. **Given** a new machine, **When** the person runs the command and answers, **Then** the watch is running at the end and
   no file was edited by hand.
2. **Given** the machine may not read the workspace, **When** the command checks, **Then** it stops there, says which role
   is missing, on what, for which identity, and gives the command an administrator must run. Running it again later goes
   on from that point.
3. **Given** the hosts the application called in the last day, **When** they are shown, **Then** the person approves them
   one by one or several at once, sees for each how often it was called, and nothing is approved without an answer.
4. **Given** a host is approved later, **When** the person runs the command for it, **Then** it is added without numbering
   anything by hand, and the watch reads it.
5. **Given** a key is made, **When** it is shown, **Then** it is shown once, the person is told to store it, and the
   command says how to check later that the stored one is right.
6. **Given** the command was run before, **When** it is run again, **Then** it shows what is already set and asks only
   for what is missing or what the person wants to change. Nothing is lost.
7. **Given** a second workspace, such as staging, **When** the person asks for it, **Then** the command adds it as its own
   watch, with its own key and port, without the person choosing a port.

---

### User Story 2 - The first part creates the machine and says who must do what (Priority: P2)

On their computer, a person runs one command. It checks that they are signed in to the right subscription, shows what
would be created, asks for a yes, creates the machine, and then says plainly what the person cannot do alone: which roles
someone else must give, to whom, with the exact commands to send them.

**Why this priority**: creating the machine was not the hard part, but its two traps cost hours: the wrong subscription,
and roles that a Contributor cannot give.

**Independent Test**: with a stub of the Azure command line, the command refuses the wrong subscription, shows the
preview before creating, and prints the role commands when the person may not assign roles.

**Acceptance Scenarios**:

1. **Given** the active subscription is not the one of the resource group, **When** the command starts, **Then** it says
   so and names the right one, before anything else.
2. **Given** the preview lists something to change or delete, **When** it is shown, **Then** the command stops and creates
   nothing unless the person says yes to exactly that.
3. **Given** the person may not assign roles, **When** the machine is created, **Then** the command prints, ready to send,
   the commands for the administrator: the role on the workspace for the machine's identity, and the login roles for the
   people named.
4. **Given** the person may assign roles, **When** they name the administrators, **Then** the command gives the roles and
   says what it gave to whom.
5. **Given** the machine exists, **When** the command ends, **Then** it says how to open a terminal on it, with which
   tier of Bastion, and what to run there.

---

### User Story 3 - A person can see at any time whether the setup is whole (Priority: P2)

One command on the machine answers: is everything that should be on, on? It lists the watch, each source, the alert
channel, the approved hosts, who may enter, and for each thing that is off, the reason and the command that fixes it.

**Why this priority**: an install that stopped half-way looked finished for hours. A check that says "whole" or "not
whole" would have caught it at once.

**Independent Test**: on a machine with one part missing, the command names that part and exits with a failure.

**Acceptance Scenarios**:

1. **Given** a complete setup, **When** the check runs, **Then** it says so in one line and exits with success.
2. **Given** an install that stopped half-way, **When** the check runs, **Then** it names what is missing.
3. **Given** the alerts have no channel, **When** the check runs, **Then** it says that nobody will be warned.

---

### Edge Cases

- The terminal in the browser loses characters when a long line is pasted: the command never needs a long line pasted,
  and when it reads a secret it says how many characters it got, never the secret.
- The person stops the command half-way: what was done stays, nothing is left half-written, and the next run goes on.
- The person signed in with their own account, not as the first administrator: the command works the same and asks for
  `sudo` itself.
- The workspace has no data for a source: the command says which, that it is not an error of the install, and who
  must send those logs.
- A host in the list looks like one of the organisation's but is not: the command never approves by a pattern, and says
  that a name alone proves nothing.
- The machine has more than one identity: the command finds which one may read the workspace and writes it, instead of
  failing on every source.
- No package can be copied to the machine: the command downloads it itself and checks it before using it.

## Requirements *(mandatory)*

### Functional Requirements

**On the machine**

- **FR-001**: One command MUST take a new machine to a running watch by asking questions. No file is edited by hand.
- **FR-002**: The command MUST make every key it needs, show each once, store only its fingerprint, and say how to check
  a stored key later.
- **FR-003**: The command MUST check that the machine can read the workspace before it goes on. When it cannot, it MUST
  say which role is missing, on what, for which identity, and print the command for an administrator.
- **FR-004**: The command MUST show the hosts the application called, with how often, and let the person approve them.
  It MUST NOT approve a host without the person's answer, and MUST NOT approve by a pattern.
- **FR-005**: A person MUST be able to add and remove an approved host, and list them, with one command each, and the
  watch MUST read the change.
- **FR-006**: The command MUST set the alert channel, or say clearly that none is set and nobody will be warned.
- **FR-007**: The command MUST be safe to run again: it keeps what is set, asks for what is missing, and never writes a
  setting twice.
- **FR-008**: The command MUST add a further workspace as its own watch, choosing a free port itself.
- **FR-009**: The command MUST end with a report of what is on, what is off, and what is left for a person to do.

**On the person's computer**

- **FR-010**: One command MUST create the machine: it checks the subscription, shows the preview, and creates only after
  a yes.
- **FR-011**: The command MUST stop when the preview would change or delete something, unless the person agrees to it.
- **FR-012**: The command MUST find out whether the person may assign roles. If not, it MUST print the commands for
  whoever may, complete with the names; if yes, it MUST give the roles the person asks for and say what it gave.
- **FR-013**: The command MUST NOT give any role the person did not name, and MUST NOT give itself or the agent anything.

**The check**

- **FR-014**: One command on the machine MUST say whether the setup is whole, list what is off with the reason and the
  fix, and exit with a failure when something that should be on is off.
- **FR-015**: The install MUST end by running that check and showing its result.

**For every command**

- **FR-016**: A secret MUST be read hidden, never written on a command line, never printed after the moment it is made.
- **FR-017**: Every message a person may need to act on MUST say what happened, why, and the next command.
- **FR-018**: The guide MUST fit on the commands: it says what to run and what each question means, and no longer walks
  a person through hand-written files.

### Key Entities

- **Setup state**: what is set and what is missing: workspace, identity, keys, approved hosts, alert channel, watches.
- **Approved host**: the name, when it was approved.
- **Role request**: what must be given, to whom, on what, and the command for it.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: A person who knows Azure and has never used Intrusion Sentinel gets from an empty resource group to a
  running watch with alerts in under one hour, with the guide alone and no other help.
- **SC-002**: In that time the person edits no file by hand.
- **SC-003**: Every way the first real install failed or stalled is either prevented or explained by a message: the wrong
  subscription, a role the person could not give, a key stored wrong, a pasted line that lost characters, an install that
  stopped half-way.
- **SC-004**: Running the setup a second time changes nothing that was right.
- **SC-005**: After any install, the check says "whole" or names what is missing: it is never silent about a part that
  is off.

## Assumptions

- The person has the Azure command line on their computer and is signed in. The second part needs only the machine.
- The agent that writes this code does not call Azure: it is tried with stubs. A person tries it on a real
  subscription, and the guide says what was tried.
- Approving hosts stays a person's judgement. The command makes it quick and safe to record, not automatic.
- Giving roles in Azure stays a person's act: the command runs with the person's own sign-in, and only for what they name.
- Signing in to the page is the subject of [another specification](../005-entra-page-sign-in/spec.md); this one sets it
  up when that exists.
- No customer's or tenant's name is written in the repository.
