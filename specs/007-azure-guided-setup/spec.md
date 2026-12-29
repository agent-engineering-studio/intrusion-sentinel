# Feature Specification: A complete setup on Azure after one sign-in

**Feature Branch**: `007-azure-setup`

**Created**: 2026-12-29

**Status**: Approved by a person on 2026-12-29

**Input**: User description: "I had to use an AI assistant a lot to install Sentinel on Azure: the approved domains, the administrators, Entra ID and the rest. The install must be complete with these. The approved domains must be read from the subscriptions automatically and confirmed. A person should only sign in to Azure; if they have the permissions, the setup goes on. They should not be given commands to run one by one."

It builds on [Azure log watch](../003-azure-log-watch/spec.md) and [Azure-only mode](../004-azure-only-mode/spec.md).

## Why

The first real install on Azure took a day, and most of it was a person typing commands that someone else dictated:
which of two subscriptions to select, how to list the resources and compare them by eye with the hosts the application
calls, how to write the settings file one numbered line at a time, how to give a role, how to read a log. Each command was
small. Together they need an expert next to the person, and that is not an install.

Almost everything that was dictated, Azure already knows: which subscriptions the person can see, which resources are in
them and under which host names, who may give roles, which workspace holds the logs. The setup must ask Azure, not the
person.

So the rule is: **the person signs in to Azure once and starts the setup. The setup finds what it can, shows it, and asks
only for decisions.** It never asks the person to run a command and paste back the result.

### Terms

- **The setup**: one program a person starts on their own computer after signing in to Azure.
- **A decision**: something only a person can answer: which application to watch, who may enter, whether a host is theirs.
- **Approved host**: a host the watched application may call, by its exact name.
- **A host of yours**: a host name that Azure itself gives for a resource in a subscription the person can read.

## Clarifications

### Session 2026-12-29

- Q: How are the approved hosts chosen? → A: The setup reads the resources of the person's subscriptions, finds which of
  the hosts the application calls belong to them, and proposes those. The person confirms. Nobody compares lists by eye.
- Q: What does a person have to do? → A: Sign in to Azure and start the setup. If their sign-in has the permissions, the
  setup goes on by itself. It gives no commands to run by hand.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Sign in, start, answer, done (Priority: P1)

A person signs in to Azure and starts the setup. It finds the subscriptions, shows the workspaces that hold logs and asks
which application to watch. It creates the machine after showing what it would create, sets Intrusion Sentinel up on it,
checks that the logs can be read, proposes the approved hosts, sets the alert channel, starts the watch, and ends with a
report. The person never opens a terminal on the machine and never edits a file.

**Why this priority**: it is the request: an install a person can do alone.

**Independent Test**: with a stand-in for Azure that answers as a real subscription would, run the setup with prepared
answers; at the end the machine's settings are complete, the watch is started, and the report matches. No step asked the
person to run anything.

**Acceptance Scenarios**:

1. **Given** a person signed in to Azure with the permissions, **When** they start the setup and answer its questions,
   **Then** the watch is running at the end and they ran no other command.
2. **Given** several subscriptions, **When** the setup starts, **Then** it lists them with what it found in each and asks
   which holds the application and which will hold the machine. It never fails for a subscription "not selected".
3. **Given** what would be created, **When** it is shown, **Then** nothing is created before the person says yes, and
   anything that would be changed or deleted is said apart and needs its own yes.
4. **Given** the setup was stopped half-way, **When** it is started again, **Then** it finds what exists, says what is
   done, and goes on from there. Nothing is created twice.
5. **Given** a machine that already runs Intrusion Sentinel, **When** the setup is started, **Then** it shows its state
   and offers only what is missing or what the person asks to change.
6. **Given** a secret is needed (a key, the address of the Teams channel), **When** the setup handles it, **Then** it is
   shown or asked once, on the person's own screen, and is never left where Azure or a log keeps it.

---

### User Story 2 - The approved hosts are found, not typed (Priority: P1)

The setup reads which hosts the application called, and the host names Azure gives for the resources of the person's
subscriptions. It shows three groups: the hosts that are theirs, Microsoft's own sign-in and platform hosts, and the
hosts it could not place. The first two are proposed; the third is not. The person confirms, and may add or remove.

**Why this priority**: this took the longest, was done by eye, and is where a mistake matters most: an attacker's host
approved by accident is never reported again.

**Independent Test**: with stored calls and a stored list of resources, the setup places each host in the right group;
a look-alike name that no resource has is in the third group and is not proposed.

**Acceptance Scenarios**:

1. **Given** a host the application calls that is exactly the host name of one of the person's resources, **When** the
   list is shown, **Then** it is proposed, with the resource it belongs to and its resource group.
2. **Given** a host that only resembles the organisation's names, **When** the list is shown, **Then** it is in the group
   that could not be placed, and is not proposed.
3. **Given** a host whose resource was created recently, **When** it is proposed, **Then** it is marked as new, with the
   date, so that the person looks twice.
4. **Given** a host that is in no subscription the person can read, **When** the list is shown, **Then** the setup says
   that it may be in a subscription they cannot see, and that only someone who sees it can confirm it.
5. **Given** the person confirms, **When** the setup writes the list, **Then** only the confirmed hosts are approved, and
   the report names those left out, which the watch will report.
6. **Given** an internal address or the address of the cloud's metadata, **When** the list is shown, **Then** it is never
   proposed, and the setup says why approving it would switch its watch off.
7. **Given** a later change of the application, **When** the person runs the setup again, **Then** it proposes the new
   hosts in the same way and removes none without asking.

---

### User Story 3 - What the person may not do is said once, completely (Priority: P1)

The setup needs things that only some people may do: give the machine the right to read the logs, give people the right
to sign in to the machine. It finds out whether the signed-in person may. If yes, it asks who and does it. If not, it
goes on with everything else and ends with **one** message for whoever may: what to give, to whom, on what, ready to
send. Later, when that is done, starting the setup again finishes the rest.

**Why this priority**: twice the install stopped on a role nobody present could give, and each time it was discovered by
a failed command.

**Independent Test**: with a stand-in where the person may not assign roles, the setup creates what it can, gives no
role, and prints the complete request; with one where they may, it gives exactly the roles named.

**Acceptance Scenarios**:

1. **Given** the person may assign roles, **When** they name the administrators and the viewers, **Then** the setup gives
   those roles and says what it gave to whom.
2. **Given** the person may not assign roles, **When** the setup reaches that step, **Then** it does not fail: it finishes
   what it can and prints one request for an administrator, with every name filled in.
3. **Given** the request was fulfilled later, **When** the setup is started again, **Then** it sees the roles and finishes.
4. **Given** any role, **When** the setup gives it, **Then** it is one the person named, on the machine or on the
   workspace, and never a wider one.

---

### User Story 4 - Anyone can see whether the setup is whole (Priority: P2)

One command answers: is everything that should be on, on? It lists the machine, the watch, each source of logs, the alert
channel, the approved hosts, who may enter, and for each thing that is off, the reason and what fixes it.

**Why this priority**: an install that had stopped half-way looked finished for hours.

**Independent Test**: with one part missing, the command names that part and ends as a failure.

**Acceptance Scenarios**:

1. **Given** a complete setup, **When** the check runs, **Then** it says so in one line.
2. **Given** an install that stopped half-way, **When** the check runs, **Then** it names what is missing.
3. **Given** the alerts have no channel, **When** the check runs, **Then** it says that nobody will be warned.
4. **Given** a source of logs that has no data, **When** the check runs, **Then** it says that it is not a fault of the
   install, and who must send those logs.

---

### Edge Cases

- The person is signed in to more than one organisation: the setup asks which, once.
- A resource that an attacker created in the subscription has a real host name too: being found is not being approved.
  The person still confirms, and what is new is marked.
- The application calls a host through another name of the same resource (a regional name, a custom domain): the setup
  recognises the names Azure itself gives for the resource, and puts the others in the group it could not place.
- The workspace has no calls yet, because the application is new: the setup says so, approves nothing, and says to run it
  again after a day.
- The person's sign-in expires in the middle: the setup says so and goes on after a new sign-in, without starting over.
- Nothing can be copied to the machine and no port is open on it: the setup reaches it only by the ways Azure gives for a
  machine that is closed to the internet.
- A step fails on Azure's side: the message says what was being done, what Azure answered, and what the person can do.

## Requirements *(mandatory)*

### Functional Requirements

**One sign-in, no dictated commands**

- **FR-001**: After the person signed in to Azure, one program MUST carry the whole setup, from an empty resource group
  to a running watch.
- **FR-002**: The setup MUST NOT ask the person to run a command, to copy an output, or to edit a file. It asks only for
  decisions, and shows what it found for each.
- **FR-003**: The setup MUST find by itself the subscriptions, the workspaces that hold logs, the machine's identity and
  its client id, and MUST work across subscriptions without the person selecting one.
- **FR-004**: The setup MUST set Intrusion Sentinel up on the machine without the person opening a terminal on it.
- **FR-005**: The setup MUST be safe to start again: it finds what exists, creates nothing twice, and asks only for what
  is missing or to be changed.
- **FR-006**: The setup MUST show what it would create before creating it, and anything it would change or delete apart,
  each needing its own yes.

**The approved hosts**

- **FR-007**: The setup MUST read the hosts the application called and the host names that Azure gives for the resources
  of the subscriptions the person can read, and place each called host in one of three groups: a host of yours, a host of
  Microsoft's platform, not placed.
- **FR-008**: A host is "of yours" only when it is exactly a host name Azure gives for a resource. A name that resembles
  one, or matches a pattern, MUST NOT count.
- **FR-009**: The setup MUST propose the first two groups and MUST NOT propose the third. Nothing is approved before the
  person confirms.
- **FR-010**: For each proposed host the setup MUST show the resource, its group and subscription, how often it was
  called, and MUST mark a resource created in the last 30 days.
- **FR-011**: Internal addresses and the cloud's metadata address MUST never be proposed.
- **FR-012**: The list of Microsoft's platform hosts MUST be a short fixed list of exact names, kept in the toolkit.

**Permissions and roles**

- **FR-013**: The setup MUST find out what the signed-in person may do before it needs it, and MUST NOT discover a
  missing permission by a step that fails half-way.
- **FR-014**: When the person may assign roles, the setup MUST give the roles the person names: reading the logs for the
  machine's identity, and signing in to the machine for the people named, as administrator or as user.
- **FR-015**: When the person may not, the setup MUST finish everything else and print one complete request for whoever
  may.
- **FR-016**: The setup MUST NOT give a role the person did not name, MUST NOT give a role wider than needed, and MUST
  NOT give anything to itself or to an AI agent.

**Secrets**

- **FR-017**: A key MUST be shown to the person once, on their own screen. Only its fingerprint is kept on the machine.
- **FR-018**: No secret MUST be written on a command line, in a log, or anywhere Azure keeps the input or the output of
  what it runs on the machine.

**The check and the guide**

- **FR-019**: One command MUST say whether the setup is whole, name what is off with the reason and the fix, and end as a
  failure when something that should be on is off.
- **FR-020**: The setup MUST end with that check and show its result.
- **FR-021**: Every message a person may need to act on MUST say what happened, why, and what to do.
- **FR-022**: The guide MUST be: sign in, start the setup, what each question means. It no longer walks a person through
  commands and hand-written files; those stay in the reference, for who wants to do it by hand.

### Key Entities

- **What was found**: subscriptions, workspaces, resources and their host names, what the person may do.
- **Setup state**: what is done and what is missing: machine, identity, roles, keys, approved hosts, alert channel, watch.
- **Host proposal**: the host, its group, the resource it belongs to, how often it was called, new or not, confirmed or not.
- **Role request**: what must be given, to whom, on what.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: A person who knows Azure and has never used Intrusion Sentinel goes from an empty resource group to a
  running watch with alerts in under 30 minutes, without any help.
- **SC-002**: In that time the person runs two commands: the sign-in to Azure and the setup. They edit no file and open
  no terminal on the machine.
- **SC-003**: On the first real install, 23 of the 30 hosts approved by hand were exactly host names of the
  organisation's resources in the subscriptions the person could read, or of Microsoft's platform. The setup proposes all
  of such hosts by itself, and none of the other seven.
- **SC-004**: In the tests, no host that is not exactly a resource's host name is ever proposed as "of yours".
- **SC-005**: Every way the first real install failed or stalled is prevented or explained by one message: the wrong
  subscription, a role the person could not give, a key stored wrong, a pasted line that lost characters, an install that
  stopped half-way.
- **SC-006**: Starting the setup a second time on a complete install changes nothing.
- **SC-007**: No secret appears in a log, on a command line, or in what Azure keeps of the commands it ran.

## Assumptions

- The person has the Azure command line on their computer. Signing in is the only thing asked of them before the setup.
- "If they have the permissions, the setup goes on" does not mean that it stops otherwise: it does everything their
  permissions allow and says exactly what is left for someone else.
- Approving a host stays a person's decision. Reading the subscriptions makes the proposal right and quick; it does not
  replace the yes. A resource can be in the subscription because an attacker put it there.
- The setup reaches the machine through the ways Azure offers for a machine with no port open. **Not verified yet**:
  that those ways can carry a secret without Azure keeping it; the plan must check it on Microsoft's documentation, and
  otherwise make the keys on the person's computer and send the machine only their fingerprints.
- The agent that writes this code does not call Azure. It is tried with a stand-in; a person tries it on a real
  subscription, and the guide says what was tried.
- Signing in to the page is [another specification](../005-entra-page-sign-in/spec.md). This one names the administrators
  and the viewers once, for the machine and for the page together.
- No customer's or tenant's name is written in the repository.
