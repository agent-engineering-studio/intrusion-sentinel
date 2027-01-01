# Feature Specification: One MCP server for everything an installation watches

**Feature Branch**: `015-one-mcp-server`

**Created**: 2026-12-31

**Status**: Approved by the owner's answers of 2026-12-31 (see Clarifications): every key that reads the machine reads the watches, and the paths of the watches are no longer published

**Input**: User description: "I cannot have all these MCP servers, one for each watch of Azure (/azure-mcp/mcp, /azure-mcp-<name>/mcp, ...). It must be a single one for everything. The MCP server must give the logs of everything: the machine, Azure, and in the future Google and AWS too, according to the kind of installation and to what was set up."

It replaces what [the published watches](../012-published-watches/spec.md) decided: there each watch got a path and a
key of its own on the published site; here those paths go, and the machine's own server answers for every watch. It
changes who can read what: before, a key read one watch; after, a key of the machine reads them all. So a person
approves this specification before anything is built.

The names below are invented.

## Why

A machine that watches four workspaces of Azure answers on five MCP servers: its own, and one for each watch. To ask
"what happened in Azure" a person must add five servers to their AI agent, each with its own address and its own key,
and the agent must ask each in turn. Every watch has the same tool with the same name, so the only way to tell them
apart is the name the person gave the server.

The owner of such a machine said it plainly: it must be one, and it must answer for everything the installation
watches: the machine itself, the workspaces of Azure, and tomorrow the projects of Google Cloud and the accounts of
AWS. What it answers depends on the installation: a machine that watches no cloud says so, and one that watches three
workspaces names the three.

The page of the machine already works this way for its map: it reads what each watch wrote for it, with no key of a
watch. An AI agent has nothing like it.

## Clarifications

### Session 2026-12-31

- Q: Which keys of the machine's server may read every watch? → A: Every key that reads the machine's logs today.
- Q: Do the paths of each watch stay on the published site? → A: No. They are no longer published, and the install
  takes away the ones an earlier version wrote.
- The owner added: the one server must answer for everything the installation watches, the machine, Azure, and later
  Google Cloud and AWS, according to what was set up.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - One server answers for every watch (Priority: P1)

A person connects their AI agent to the machine's own MCP server, once, with one key. They ask what happened in Azure.
The agent gets one answer that covers every watch on the machine, each named, with its signals and the state of its
sources.

**Why this priority**: It is the request.

**Independent Test**: On a machine with two watches, ask the machine's server for the watches of Azure. The answer has
both, each with its name, its signals and its sources. No key of a watch was used.

**Acceptance Scenarios**:

1. **Given** a machine with two watches that run, **When** an agent asks the machine's server for the watches of
   Azure, **Then** the answer names both and gives for each what the watch's own server would give.
2. **Given** the same machine, **When** the agent asks for one watch by its name, **Then** the answer is that watch's
   alone.
3. **Given** a name that is no watch of the machine, **When** the agent asks for it, **Then** the answer says so and
   lists the names that exist.
4. **Given** a machine with no watch of Azure, **When** the agent asks, **Then** the answer says that the machine
   watches no workspace, and is not an error.
5. **Given** the answer, **When** an agent reads it, **Then** the text an attacker may have chosen is marked as
   untrusted exactly as each watch marks it.
6. **Given** the machine's server, **When** an agent lists its tools, **Then** the one for the watches of Azure is
   read-only, and nothing in it acts, proposes or approves.

---

### User Story 2 - The server says what this installation watches (Priority: P1)

Before any question about an attack, an agent can ask the one server what it covers. The answer is a short list: the
machine itself, with its guardians, and each watch of a cloud that was set up, with the cloud it reads, its name and
whether it is watching. A cloud nobody set up is not in the list, and the answer says that plainly, so that "nothing
from AWS" is never taken for "AWS is quiet".

**Why this priority**: With one server, the agent can no longer see what exists from the list of servers a person
added. It must be able to ask.

**Independent Test**: On a machine with its guardians and two watches of Azure, ask what the installation watches. The
answer names the machine and the two watches, with their cloud, and says that no other cloud is watched.

**Acceptance Scenarios**:

1. **Given** a machine with guardians and two watches of Azure, **When** an agent asks what is watched, **Then** the
   answer names the machine and both watches, each with its cloud, its name and whether it is watching.
2. **Given** a machine with no watch of a cloud, **When** an agent asks, **Then** the answer names the machine alone and
   says that no cloud is watched.
3. **Given** a cloud that this version cannot watch yet, **When** an agent asks, **Then** it is not listed as watched,
   and nothing suggests that it is.
4. **Given** a watch of a cloud added by a later version, **When** an agent asks the same tool, **Then** it appears in
   the same list and the same answer, with its cloud's name, and an agent that knew only Azure still reads it.

---

### User Story 3 - A watch that is not working is said, not left out (Priority: P1)

One watch has stopped, or was never given the right to read its workspace, or has no approved host. The single answer
names it and says that it is not watching. A person who reads "nothing happened" can trust that it was looked at.

**Why this priority**: One answer for many watches is dangerous if a missing watch looks like a quiet one.

**Independent Test**: Stop one watch of two. The answer still names both, marks the stopped one as not watching with
the time of its last reading, and says first that not everything is watched.

**Acceptance Scenarios**:

1. **Given** a watch whose service is stopped, **When** an agent asks, **Then** the watch is in the answer, marked as
   not watching, with when it last read.
2. **Given** a watch that was set up and never read anything, **When** an agent asks, **Then** it is in the answer as
   never having read.
3. **Given** any watch that is not healthy, **When** an agent asks for all of them, **Then** the answer as a whole says
   that not everything is watched, before any signal.
4. **Given** what a watch wrote that cannot be read or is not what a watch writes, **When** an agent asks, **Then**
   that watch is marked as unreadable, the others are answered, and nothing of the bad text is repeated.
5. **Given** a watch whose last reading is older than it should be, **When** an agent asks, **Then** its signals are
   shown as of that time, never as current.

---

### User Story 4 - Who may read all the watches (Priority: P2)

Today a key reads one watch. With one server, a key of the machine reads every workspace the machine watches. A person
decides which keys may.
The owner's answer: every key of the machine's server that reads today reads the watches too.

**Independent Test**: With the main key and with a key that only reads, the answer has the watches. Without a key
nothing is answered.

**Acceptance Scenarios**:

1. **Given** any key of the machine's server that reads the machine's logs, **When** it asks for the watches, **Then**
   it gets them.
2. **Given** no key, **When** anyone asks, **Then** nothing is answered, as for every other tool.
3. **Given** a key given to another program so that it reads the machine, **When** the feature is installed, **Then**
   that program can read every watch too, and the install and the guide say so.

---

### User Story 5 - The paths of each watch (Priority: P3)

The paths of each watch, each with a key of its own, are no longer published: one address is left, the machine's.
The install stops writing them and takes away the ones it wrote before. A watch's own service stays, and answers only
on the machine itself.

**Independent Test**: After the feature is installed on a machine whose site had a path for each watch, the site has
the machine's own paths and no path of a watch, for the same addresses as before.

**Acceptance Scenarios**:

1. **Given** the machine's site as it is published today, **When** the feature is installed, **Then** an agent that
   was connected to the machine's own server needs no new address and no new key to read the watches.
3. **Given** a site with a path for each watch, **When** the feature is installed, **Then** those paths are gone, the
   machine's own paths answer the same addresses as before, and the install says what it took away.
2. **Given** the check on the machine, **When** a person runs it, **Then** it no longer tells them to publish each
   watch in order to ask an AI agent about Azure.

---

### User Story 6 - The guides say one server (Priority: P3)

The guide of the watch tells a person to connect one server and shows the one question. The five commands are gone.

**Independent Test**: A person who follows only the guide connects one server and asks about every watch.

**Acceptance Scenarios**:

1. **Given** the delivered feature, **When** a reader opens "Connect Claude" in the guide of the watch, **Then** it
   gives one command, the machine's own.
2. **Given** the reference, **When** a reader looks up the tools, **Then** the one for the watches of Azure is listed
   with the machine's tools.

---

### Edge Cases

- A watch was removed: what it wrote is still on the machine. It is not shown as a watch that stopped for ever; after a
  time it is no longer listed.
- Two watches with the same name in their messages: each is told apart by the name of its service.
- Many watches with many signals: the answer for all of them stays of a size an agent can read; it says when it left
  signals out, and asking for one watch gives all of that watch's.
- A watch writes while the machine's server reads: the answer is never half of one writing and half of another.
- The machine's server runs in the mode that reads Azure itself (one watch, no machine): nothing changes there.
- A collector or an agent of another machine: they have no watches of Azure; the tool says so.
- An agent asks for hours beyond what a watch keeps: it gets what there is, and the answer says from when.
- The Azure-only mode: reading what the watches wrote calls no service at all.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: The machine's own MCP server MUST have one read-only tool that answers for every watch of Azure on the
  machine, and for one watch when its name is given.
- **FR-002**: For each watch the answer MUST carry what the watch's own tool gives: its name, whether it is healthy,
  the state of each source, the rules that are off, the signals with their check, and the approved origins.
- **FR-003**: The answer MUST name every watch that is set up on the machine, also one that is stopped, never read or
  cannot be read, with its state and the time of its last reading.
- **FR-004**: When any watch is not healthy or not current, the answer for all of them MUST say so before the signals.
- **FR-005**: Signals of a watch whose last reading is old MUST be shown as of that time.
- **FR-006**: The machine's server MUST read what each watch wrote for it, and MUST NOT hold or use a key of a watch,
  nor ask the workspace anything itself.
- **FR-007**: What a watch wrote MUST be read as data: checked for its form and its size, never run, and one that is
  not what a watch writes MUST mark that watch as unreadable without stopping the others.
- **FR-008**: Text an attacker may have chosen MUST stay marked as untrusted in the single answer, field by field, as
  in a watch's own.
- **FR-009**: The tool MUST NOT change anything: not a watch, not its settings, not its approved hosts or origins, and
  nothing in Azure.
- **FR-010**: Every key of the machine's server that may read the machine's own logs MUST be able to read the watches.
  A caller with no key, or with a key that may not read, MUST get nothing of the watches.
- **FR-011**: The install MUST NOT publish a path for a watch, and MUST take away from the site it wrote the paths of
  the watches an earlier version published, keeping the addresses that may call and the certificate. A watch's own
  service MUST go on answering on the machine itself only.
- **FR-012**: The same answer MUST be available to a program that does not speak MCP, through the machine's own API,
  under the same rule of FR-010.
- **FR-013**: The answer for all the watches MUST stay within a size an agent can read, MUST say when it left signals
  out, and MUST give all of one watch's signals when that watch is asked for by name.
- **FR-014**: The check on the machine MUST say that the machine's server answers for the watches, and MUST NOT tell a
  person to publish each watch for an AI agent.
- **FR-015**: The guide of the watch, the guide to connect Claude, the reference and the changelog MUST describe one
  server, and what a key of the machine now reads.
- **FR-016**: The machine's server MUST be able to say what this installation watches: the machine itself and each
  watch of a cloud that was set up, with the cloud, the name and whether it is watching; and MUST say which clouds are
  not watched at all.
- **FR-017**: The answer about the watches MUST name the cloud of each watch and MUST NOT be made for one cloud only:
  a watch of another cloud, added by a later version, MUST fit the same tool and the same answer with no change for an
  agent that reads it today.
- **FR-018**: A cloud that this version cannot watch MUST NOT be shown as watched, and nothing in the answers or the
  guides MUST suggest that Google Cloud or AWS is read today.

### Key Entities

- **Watch of a cloud**: one service on the machine that reads the logs of one place in one cloud. Today the cloud is
  Azure and the place a workspace; the same word will hold for a project of Google Cloud or an account of AWS.
- **Coverage**: what this installation watches: the machine, and each watch with its cloud.
- **Report of a watch**: what a watch says about itself at one moment: its sources, its signals, what is off.
- **The single answer**: the reports of every watch of the machine, each named and dated, and one line above them
  that says whether everything is watched.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: A person connects one server with one key and asks about every watch of the machine: 1 command where
  there were as many as the watches plus one.
- **SC-002**: On a machine with four watches, one question gives the signals of all four.
- **SC-003**: With one watch stopped, 100% of the answers for all the watches say that not everything is watched and
  name the one that is not.
- **SC-004**: No answer of the tool carries a key, and the machine's server holds none of a watch.
- **SC-005**: A caller without a key gets 0 signals, 0 account names and 0 addresses.
- **SC-006**: On a machine with no watch, the machine's server and its other tools behave exactly as before.
- **SC-007**: An agent that asks what the installation watches gets every watch that is set up and no cloud that is
  not, in one answer.

## Assumptions

- A watch stays a service of its own, with its own settings, its own messages and its own memory of what it said. Only
  the reading by an AI agent becomes one.
- The messages on Teams or Telegram do not change.
- The name of a watch in the answer is the one its service has; the name in its messages is shown beside it.
- What a watch wrote is at most a few minutes old when the watch runs: an agent that needs this minute's state asks
  again.
- The machine's server and the watches run on the same machine. A watch on another machine is not read.
- No watch of Google Cloud or of AWS is built here. This feature only makes sure that the one server and its answer
  are not shaped for Azure alone, so that such a watch needs no second server and no new tool when it comes.
- The machine's own logs are already answered by the same server, with the tools it has today. They do not change.
