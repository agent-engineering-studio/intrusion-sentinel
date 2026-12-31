# Feature Specification: The watches of Azure, published with the MCP server

**Feature Branch**: `012-published-watches`

**Created**: 2026-12-31

**Status**: Draft

**Input**: User description: "On the machine on Azure the install publishes the MCP server of the machine itself, but not the watches of Azure, which are the reason the machine exists. An AI agent that connects to the published site sees only the machine's own logs. Make the install publish each watch that is switched on, on its own path, for the same addresses and with the watch's own key."

It changes one requirement of [A private way in for an application](../011-private-way-in/spec.md): FR-004 there says
that the published site serves nothing but `/intrusion-mcp/`. Here it also serves the watches of Azure. Everything else
of that specification stays as it is. It changes what can be reached on the machine, so a person approves it before
anything is built.

## Why

The first person who published the site on a real machine connected Claude to it and asked what was happening in Azure.
The answer described only the machine's own `sshd` and `nginx`: the three watches of Azure that run on that machine
answer on other local ports, and the site does not lead to them. The guide still says to publish a watch by hand on
`/azure-mcp/`, but the site is written by the install and a change made by hand is overwritten.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A published site leads to the watches too (Priority: P1)

An administrator has a machine with one or more watches of Azure switched on, and asks the install to publish the MCP
server for some addresses. After the install, a caller in those addresses reaches each watch on a path of its own, and
must show that watch's key. The administrator edits no file.

**Why this priority**: Without it the published site is of no use for the machine's main purpose.

**Independent Test**: On a machine with the first watch and one named watch switched on, run the install with the
request and one range. From an address in the range, each watch's path answers "a key is needed" without a key and
answers with that watch's key. The key of the machine's own server is refused by a watch, and the other way round.

**Acceptance Scenarios**:

1. **Given** a machine whose first watch is switched on, **When** the administrator publishes the site, **Then** the
   watch's MCP server and its report answer under `/azure-mcp/` to the allowed addresses, and to nobody else.
2. **Given** a watch with a name, such as `staging`, switched on, **When** the administrator publishes the site,
   **Then** that watch answers under `/azure-mcp-staging/`.
3. **Given** a watch whose settings exist but that no person switched on, **When** the administrator publishes the
   site, **Then** no path is made for it.
4. **Given** the published site, **When** a caller asks a watch's path for anything but its MCP server and its report,
   **Then** nothing is served.
5. **Given** a machine with no watch switched on, **When** the administrator publishes the site, **Then** the site is
   exactly the one of the version before this feature.
6. **Given** a watch that was switched off or removed after the site was published, **When** the administrator
   publishes again, **Then** its path is gone.
7. **Given** a watch whose file has a name or a port the install cannot trust, **When** the administrator publishes,
   **Then** that watch gets no path, the install says which one and why, and the rest is published.

---

### User Story 2 - A person can see what is published (Priority: P2)

The install says, for each watch, the path it published. The machine's own check says which watches are published and
which are switched on but not in the site, with the command that puts them there.

**Why this priority**: A watch added after the site was published is not reachable until the site is written again;
without a word about it a person would only find out from an agent's wrong answer.

**Independent Test**: Publish the site, then switch on one more watch. The check names that watch as not published and
says what to run. Publish again: the check names it as published.

**Acceptance Scenarios**:

1. **Given** a published site with two watches, **When** the install ends, **Then** it printed one line for each watch
   with its path, and no key.
2. **Given** a watch switched on after the site was published, **When** a person runs the check, **Then** it says that
   the watch is not published and how to publish it.
3. **Given** an install that does not ask to publish, **When** the site is already there, **Then** the site is left as
   it is, as today.

---

### User Story 3 - The guides say it (Priority: P3)

The guide of the watch of Azure says that the install publishes the watches, with the path of each, instead of the block
to write by hand; the block stays for a machine whose port 443 belongs to another site.

**Independent Test**: A person who follows only the guide connects an AI agent to a watch without editing a file of the
web server.

**Acceptance Scenarios**:

1. **Given** the delivered feature, **When** a reader opens the step "Connect Claude" of the guide of the watch,
   **Then** it gives the request to the install first, and the block by hand only for a machine with a site of its own.
2. **Given** the reference, **When** a reader looks up where the server answers, **Then** the watches' paths are there.

---

### Edge Cases

- Two watches whose files give the same port: only the first gets a path, and the install says so for the second.
- A watch's file gives the port of the machine's own server or of the monitoring page: no path, and the install says so.
- A watch's file has a name with a character that is not a lower-case letter or a digit: no path, said.
- The machine's port 443 belongs to another site: nothing is published, as today, and the printed block has one more
  block for each watch.
- A watch is stopped but still switched on: its path is there and answers that the service is not available.
- A watch is switched off, removed, or moved to another port after the site was published: its path still leads to the
  old port until the site is published again. Nothing of the toolkit listens there, and a program that did would
  receive the callers' keys: the machine's check reports it as a fault, with the command that takes the path away.
- The first watch's file has a line that gives an address or a mode, which would win over what its unit sets: it is not
  published, and the install says so.
- Behind the private way every caller has the same address: the watch's key, not the address, says who calls.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: When the install publishes the site, it MUST also publish every watch of Azure that a person switched on:
  the first under `/azure-mcp/`, a watch named `<name>` under `/azure-mcp-<name>/`.
- **FR-002**: For a watch the site MUST serve only its MCP server and its report, and nothing else of that service.
- **FR-003**: A watch's paths MUST be open to the same address ranges as the rest of the site, and to nobody else.
- **FR-004**: The site MUST carry no key. Each watch MUST go on asking every call for its own key, which is not the key
  of the machine's server or of another watch.
- **FR-005**: A watch that no person switched on MUST NOT be published.
- **FR-006**: The install MUST take a watch's name and port only from the watch's own settings file, MUST check them
  before writing anything (a name of lower-case letters and digits; a port on the machine itself that is not the
  server's, the page's or another watch's), and MUST leave out a watch that fails, saying which and why.
- **FR-007**: With no watch switched on, the site MUST be the same as before this feature.
- **FR-008**: Publishing MUST stay idempotent: the same machine and the same request give the same site; a watch that
  is no longer switched on loses its path at the next publishing.
- **FR-009**: An install that does not ask to publish MUST leave a site that is there as it is.
- **FR-010**: The install MUST say, for each watch, the path it published. It MUST NOT print a key.
- **FR-011**: The machine's own check (`xrc-check`) MUST say which watches are published, and MUST name each watch that
  is switched on and not in the site, with the command to run. It MUST report as a fault a path of the site whose
  watch is no longer switched on, or answers on another port.
- **FR-012**: When port 443 belongs to another site, the block the install prints MUST include what to add for each
  watch: the same two paths, and not the rest of that service.
- **FR-013**: The feature MUST NOT add or change an MCP tool, a key role, or what an agent may do; it MUST NOT change
  the watches' own services.
- **FR-014**: The guide of the watch, the install guide, the reference and the changelog MUST describe the paths and
  how they are published.

### Key Entities

- **Watch of Azure**: one service on the machine that reads one workspace, with its own key, port and settings file.
  The first has no name; the others have one.
- **Published site**: as in specification 011, now with two paths for each watch that is switched on.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: On a machine with watches switched on, one command publishes the server and every watch, with no file
  edited by hand.
- **SC-002**: From an address outside the allowed ranges, 100% of calls to a watch's path are refused before they
  reach the watch.
- **SC-003**: From an allowed range, 100% of calls to a watch without that watch's key are refused.
- **SC-004**: On a machine with no watch switched on, the published site has no difference from the version before.
- **SC-005**: A person who asks an AI agent "what happened in Azure" through the published site gets the watch's
  answer, not the machine's.

## Assumptions

- A person who asks to publish the MCP server on a machine that watches Azure wants the watches too: there is no
  separate request. The watches are behind the same two locks, a range and a key.
- An administrator who keeps `MCP_ALLOW` in the install's settings file gives it at every upgrade: the first upgrade to
  a version with this feature therefore publishes the watches that are on. This is accepted, and said in the changelog
  and by a line of the install for each watch.
- A watch added after the site was published appears at the next publishing; the check says so in the meantime. The
  guided setup on Azure does not write the site.
- The first watch answers on the port its unit gives (8472); a named watch on the port its file gives.
- The key of a watch is made when the watch is set up; making a new one is described in the guide and is not part of
  this feature.
- No person tried the published site of 011 through Azure Private Link yet; this feature does not change that.
