# Feature Specification: The guardians, installed on every machine

**Feature Branch**: `013-guardians-by-default`

**Created**: 2026-12-31

**Status**: Approved by the owner on 2026-12-31 ("va bene la specifica 013"); FR-005, FR-009, FR-015 and FR-016 were reworded after that and are for the owner to read again

**Input**: User description: "These services (CrowdSec and its bouncer, Suricata, Falco, ModSecurity, the egress filters, WireGuard) must always be installed in the installations of Sentinel, also when Sentinel is not the first node of the network, where the machine itself has to be protected."

It changes who chooses what is installed: today a person names each guardian, after it the install chooses and a person
takes one away. So a person approves this specification before anything is built.

## Why

A person asked an AI agent what watched a real machine on Azure, set up by the guided setup. The answer: `sshd`, `nginx`
and `fail2ban`. CrowdSec, Suricata, Falco, ModSecurity and the audit of the host were missing, and the host firewall
was off. Nobody had decided that: the install adds a guardian only when a person names it, and the guided setup names
one.

The machine that watches is itself a target: whoever takes it can stop the watch or read what it sees. That is true
also when it is not the machine that faces the internet. A machine behind a closed network has few visitors, but the
ones it has matter more: a neighbour in the same network that was taken, a key that was copied, an application allowed
in. Without the guardians, what such a visitor does inside the machine leaves no trace the toolkit can read.

## Clarifications

### Session 2026-12-31

- Q: Are the VPN (WireGuard) and the egress filters in the default set? → A: No, only on request.
- Q: What does the install do on a machine with too little memory for the network IDS, and does the Azure template's
  default size grow? → A: It leaves the IDS out and says so; the template's size stays as it is.
- Q: On an upgrade, are the missing guardians added? → A: Yes, by the install itself, after it lists them.
- Q: In which order with the published watches (012)? → A: After it: no code of this feature before 012 is committed.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A new machine is protected without asking (Priority: P1)

An administrator installs Intrusion Sentinel on a new machine and names no guardian. After the install the machine has
the whole default set, each one watching and none of them stopping traffic that the version before let through. The
install says, guardian by guardian, what it installed.

**Why this priority**: It is the requirement. Everything else is about the cases where it cannot hold as it is.

**Independent Test**: On a clean supported machine with enough memory, run the install with no list. Ask the server
which guardians it has: every one of the default set is installed, running and in detection.

**Acceptance Scenarios**:

1. **Given** a clean machine, **When** the administrator runs the install and names no guardian, **Then** every
   guardian of the default set is installed and running.
2. **Given** that install, **When** it ends, **Then** no guardian blocks traffic that was let through before, the host
   firewall is as the administrator left it, and nothing listens on a port that was closed before.
3. **Given** that install, **When** it ends, **Then** it printed one line for each guardian: installed, already there,
   left out by the administrator, or not installed and why.
4. **Given** a machine that is not the first node of its network, **When** the administrator runs the same install,
   **Then** the result is the same set.
5. **Given** the guided setup on Azure, **When** it installs the toolkit on the machine, **Then** the machine gets the
   same default set as any other.

---

### User Story 2 - A person takes one away, and it stays away (Priority: P1)

An administrator has a reason not to run one guardian: the organisation already has an IDS, or a rule says that nothing
on the machine calls a service outside one cloud. They say so once. The install leaves that guardian out, remembers it,
and every later run and every check says that it is left out by choice.

**Why this priority**: "Always" without a way out makes the install unusable where a rule forbids one guardian, and a
person would then install nothing.

**Independent Test**: Install leaving one guardian out. Run the install again with no option: the guardian is still not
there, and the check says "left out by the administrator", not "missing".

**Acceptance Scenarios**:

1. **Given** an administrator who leaves one guardian out, **When** the install ends, **Then** that guardian is not
   installed and the others of the set are.
2. **Given** that machine, **When** the install runs again and says nothing about that guardian, **Then** it is still
   left out.
3. **Given** that machine, **When** the administrator asks for the guardian again, **Then** it is installed and the
   choice is forgotten.
4. **Given** a guardian left out, **When** a person or an agent reads the state of the protection, **Then** it is shown
   as left out by a person, with the day, and apart from a guardian that is missing by accident.
5. **Given** a guardian that was installed before and is now left out, **When** the install runs, **Then** it is not
   removed: the install says that it is still there and how to remove it.

---

### User Story 3 - A machine where one guardian cannot run (Priority: P2)

Some machines cannot hold the whole set: too little memory for the network IDS, a kernel too old for the watch inside
the host, no way out to a package repository. The server and the other guardians are installed all the same. The
install, the check and the posture say which guardian is not there and what the machine lacks.

**Why this priority**: One guardian that fails must not leave the machine with no toolkit at all, and must not be
silent either.

**Independent Test**: On a machine below the memory the network IDS needs, run the install. The server and the other
guardians are there; the IDS is reported as not installed, with the memory the machine has and the memory it needs.

**Acceptance Scenarios**:

1. **Given** a machine that lacks what one guardian needs, **When** the install runs, **Then** it finds that out before
   it installs that guardian, installs the rest, and ends saying which guardian is not there and why.
2. **Given** a guardian whose installation fails half-way, **When** the install ends, **Then** the server is installed
   and working, and the failure is named with where to read more.
3. **Given** that machine, **When** a person runs the check or an agent reads the posture, **Then** the guardian that
   is not there is a finding with the reason, not only "missing".
4. **Given** the machine later gets what it lacked, **When** the install runs again, **Then** the guardian is
   installed.

---

### User Story 4 - A machine that already runs an earlier version (Priority: P2)

An administrator upgrades a machine installed before this feature, with fewer guardians than the default set.
The install lists the guardians of the default set that are missing, then adds them by itself, in detection: the
administrator who does not want one leaves it out.

**Why this priority**: Most machines that exist are in this state, the one that started this specification too.

**Independent Test**: On a machine installed by the version before with one guardian, run the new install with no
option: it lists the missing guardians first, and at the end the machine has the whole default set.

**Acceptance Scenarios**:

1. **Given** a machine of an earlier version, **When** the new install runs, **Then** before it changes anything it
   lists the guardians of the default set that the machine does not have.
2. **Given** that machine, **When** the install ends, **Then** the missing guardians are installed in detection, the
   guardians that were there are configured as they were, and a guardian that a person had switched to blocking still blocks.
3. **Given** a guardian of the organisation's own that the toolkit did not install, **When** the install runs,
   **Then** it is not replaced and its configuration is not changed.

---

### User Story 5 - What is said is true (Priority: P3)

The guides, the reference and the answers of the server describe the default set, how to leave a guardian out, what
each guardian needs and which of them call a service outside the machine.

**Independent Test**: A reader of the install guide can say, without reading the scripts, what a plain install puts on
the machine and what each of those guardians sends out.

**Acceptance Scenarios**:

1. **Given** the delivered feature, **When** a reader opens the install guide, **Then** the plain command is the
   recommended one and the default set is listed with what each guardian needs.
2. **Given** a machine in the Azure-only mode, **When** a person asks what is refused and what still leaves the machine,
   **Then** the guardians that fetch their own updates outside Microsoft's services are named.
3. **Given** the guide of the machine on Azure, **When** a reader chooses a size, **Then** the guide says that the
   default size does not hold the network IDS, and which size does.

---

### Edge Cases

- The machine has no way out to the package repositories: the server is installed from the package, each guardian that
  needs a download is reported as not installed, and nothing is left half-configured.
- A guardian is already on the machine, installed by the organisation with its own rules: the toolkit reads its log if
  it can and changes nothing of it, as today.
- An administrator leaves every guardian out: the install does it, and the check says that the machine is watched by
  nothing but its own logs.
- A guardian needs another: the decoys need the watch inside the host. Leaving out the one that is needed leaves out
  the one that needs it, and the install says so.
- Two runs at once, or a run interrupted: the next run ends in the same state as a single clean run.
- The lab's test server and the Docker image choose their own set at build: they keep the set they have today.
- A machine in the Azure-only mode gets CrowdSec and Suricata by default: their updates come from outside Microsoft's
  services, and the mode's status says so in the same words as the guide.
- The memory is enough at install and too little later, because the organisation added a service: the guardian that
  stops is a finding of the posture, as a stopped guardian is today.

## Requirements *(mandatory)*

### Functional Requirements

**The default set**

- **FR-001**: An install that names no guardian MUST install the default set: fail2ban, CrowdSec with its firewall
  bouncer switched off, the network IDS (Suricata), the watch inside the host (Falco), the web application firewall
  (ModSecurity) and the audit of the host.
- **FR-002**: The VPN (WireGuard) and the egress filters that build on it MUST stay installed only on request: the VPN
  opens a port to the internet and needs a public address, which a person gives.
- **FR-003**: The decoys and the tool with which a person approves fixes (`xrc-remediate`) MUST stay installed only on
  request: the owner did not name them, the first puts files and web paths on the machine and the second is a way to
  change it.
- **FR-004**: The default set MUST be the same on every machine, whatever its place in the network and however the
  install was started: by hand, from a settings file, or by the guided setup of a cloud.
- **FR-005**: A guardian named on request MUST be added to the default set, not replace it. An exact list, which
  remembers nothing, exists for an image built once and started many times: the lab's test server and the Docker image
  use it.

**Nothing more is blocked, nothing more is opened**

- **FR-006**: Installing a guardian MUST NOT switch on blocking. CrowdSec's bouncer, the web application firewall and
  the egress filters stay in detection until a person approves the catalogue fix on the machine, as today. fail2ban
  bans as it does today.
- **FR-007**: The install MUST NOT enable the host firewall and MUST NOT change its rules, except the rules a guardian
  already adds today when the firewall is on.
- **FR-008**: The default set MUST NOT open a port to the network that was closed before the install.
- **FR-009**: The feature MUST NOT add an MCP tool and MUST NOT change a key role, an action or what an agent may do.
  The read-only answers about the guardians gain the outcome and its reason, and nothing else. An agent MUST NOT be
  able to install a guardian, remove one or change the choice of a person.

**Leaving one out**

- **FR-010**: A person MUST be able to leave any guardian of the default set out, one by one, on the command line and
  in the settings file.
- **FR-011**: The choice MUST be kept on the machine with its day, and later runs that say nothing MUST respect it.
  Asking for the guardian again MUST install it and forget the choice.
- **FR-012**: Leaving out a guardian that is installed MUST NOT remove it or stop it. The install MUST say that it is
  still there.
- **FR-013**: The state of the protection, as a person and an agent read it, MUST tell apart a guardian left out by a
  person from one that is missing, and the posture MUST NOT repeat a finding about a guardian left out by a person at
  the same severity as one that is missing by accident: it says once that a person chose it.

**Where one cannot run**

- **FR-014**: Before it installs a guardian the install MUST check what that guardian needs on this machine: the memory
  for the network IDS, the kernel for the watch inside the host, a web server for the web application firewall.
- **FR-015**: On a machine with less memory than the network IDS needs, the install MUST leave the IDS out, unless a
  person asked for it by name, install the rest and say so, with the memory the machine has and the memory the IDS needs. The default size of the machine of
  the Azure template stays as it is; its guide says that this size does not hold the IDS and which size does.
- **FR-016**: A guardian that cannot be installed, or whose installation fails, MUST NOT stop the install of the server
  and of the other guardians. The install MUST name it and give the reason, and MUST record the outcome of every guardian
  where a program can read it. When an installation failed, the install MUST also end with a result of its own, which
  a program can tell apart from a whole install; a guardian that cannot run on this machine is an expected state and
  does not change the result.
- **FR-017**: A failed installation MUST leave nothing of that guardian running half-configured, and a later run MUST
  be able to finish it.
- **FR-018**: The check on the machine and the posture MUST show a guardian of the default set that is not there with
  the reason found at install, and with the command that installs it.

**Machines that exist**

- **FR-019**: On a machine of an earlier version the install MUST list, before it changes anything, the guardians of
  the default set that are not there, and MUST then install them as on a new machine, unless a person left them out.
- **FR-020**: An upgrade MUST keep the configuration and the mode of every guardian already there, and MUST NOT touch
  a guardian the toolkit did not install.
- **FR-021**: The install MUST stay idempotent: the same machine and the same request give the same state, and a
  second run changes nothing but the restart.

**What is said**

- **FR-022**: The install MUST print one line for each guardian of the default set with its outcome.
- **FR-023**: The guides MUST name, for each guardian of the default set, the services outside the machine that it
  calls and what it sends them. The status of the Azure-only mode MUST name the guardians whose updates come from
  outside Microsoft's services.
- **FR-024**: The install guide, the guide of the machine on Azure, the reference and the changelog MUST describe the
  default set, how to leave a guardian out, what each one needs, and what an upgrade does.

### Key Entities

- **Guardian**: a security program beside the server, whose log the server reads. It has a role, a state, a mode
  (detection or blocking) and what it needs to run.
- **Default set**: the guardians a plain install puts on every machine.
- **Choice of a person**: a guardian left out on purpose, with the day. It lives on the machine and only a person on
  the machine changes it.
- **Outcome**: for each guardian of the set after an install: installed, already there, left out by a person, or not
  installed with a reason.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: On a clean supported machine with enough memory, one command with no list of guardians leaves 100% of
  the default set installed and running.
- **SC-002**: After that install, the count of guardians in blocking mode and the list of ports open to the network
  are the same as after an install of the version before with fail2ban alone.
- **SC-003**: On a machine where one guardian cannot run, the server answers after the install, and 100% of the
  guardians that are not there are named with a reason by the install, by the check and by the posture.
- **SC-004**: A guardian left out by a person is still left out after 3 later runs that say nothing about it.
- **SC-005**: A machine created by the guided setup on Azure has the same guardians as a machine of the same size
  installed by hand with the plain command.
- **SC-006**: A person who asks an AI agent "what protects this machine" gets, for every guardian of the default set,
  one of four answers: running, left out by a person, cannot run here and why, or failed and why. Never only "missing".
- **SC-007**: The lab's test server and the Docker image have the same guardians before and after this feature.

## Assumptions

- "Always installed" means installed by the install without being asked, with a way for a person to leave one out. It
  does not mean that a person can no longer decide.
- The audit of the host is in the default set although the owner did not name it: it is the toolkit's own, it reads
  only, it calls nothing outside, and it is what finds an intruder who cleaned the logs.
- CrowdSec's firewall bouncer comes with CrowdSec and stays off, as today.
- A guardian in detection changes no traffic. fail2ban is the exception that exists today and is not changed.
- The package repositories of the guardians are reachable from the machine: the machine of the Azure template may go
  out to the web.
- The work on the published watches ([012](../012-published-watches/spec.md)) changes the same install and is delivered
  first; this feature builds on it.
- No removal of a guardian is added: removing stays a job for a person, described in the guide.
- What each guardian sends outside the machine does not change with this feature; it only happens on more machines,
  which is why FR-023 asks to say it.
