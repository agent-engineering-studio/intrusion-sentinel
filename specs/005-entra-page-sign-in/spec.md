# Feature Specification: The page is seen only after signing in

**Feature Branch**: `specs-005-006`

**Created**: 2026-12-29

**Status**: Approved by a person on 2026-12-29

**Input**: User description: "The map is for everyone, but it is reached only after signing in: with Microsoft Entra ID when Sentinel runs in Azure, with user name and password otherwise. This changes what was done before. The administrator of Sentinel is the same role we give on the machine as administrator; the other users sign in and see only the map."

It goes with [Azure-only mode](../004-azure-only-mode/spec.md), which it does not change.

## Why

The monitoring page has two parts. The map shows the attacks received, who is banned and where the server is. The
administrator's part shows the advice, the state of the host and the administrators' activity. Today the map is open to
anyone who can reach the page, with no sign-in, and the administrator's part asks for one shared user name and password.

Two things are wrong for an organisation:

- **The map says where the server is and who attacks it.** That is useful to the people of the organisation and to its
  customers, not to a stranger. Nothing of the page should be readable without knowing who is reading.
- **One shared password** cannot tell who entered, cannot be taken away from one person, and has no second factor.

So the rule becomes: **nobody sees anything before signing in**. Who signs in sees the map. Who is an administrator
also sees the administrator's part. How a person signs in depends on where the server runs.

### Terms

- **The map**: the first part of the page, for every person who signed in.
- **The administrator's part**: every other tab, and what they read.
- **Viewer**: a person who signed in and is not an administrator. Sees the map only.
- **Administrator**: a person who also sees the administrator's part.
- **Entra sign-in**: signing in with Microsoft Entra ID. For a server in Azure.
- **Password sign-in**: signing in with a user name and a password kept on the server. For a server elsewhere.

## Clarifications

### Session 2026-12-29

- Q: Is the map open to anyone? → A: No. It is for everyone who signed in, administrators or not, and for nobody else.
  This changes the earlier behaviour, where the map needed no sign-in.
- Q: How does a person sign in? → A: With Microsoft Entra ID when the server runs in Azure. With a user name and a
  password when it does not.
- Q: Who is an administrator with the Entra sign-in? → A: Who holds the Azure role that lets a person sign in to the
  machine as administrator. The same role, given in the same place. Every other account of the organisation is a viewer.
- Q: With the Entra sign-in, do the user name and the password still work? → A: No. One way in for each server.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Nothing is shown before signing in (Priority: P1)

Someone who is not signed in opens the page. They see only the request to sign in: no map, no number, no name, no place.
The same holds for whatever the page reads in the background.

**Why this priority**: it is the change of rule. It is also the part that protects a server today, whatever the way to
sign in.

**Independent Test**: without a session, ask the page and each thing it reads; every answer is a refusal or the sign-in,
and none carries data.

**Acceptance Scenarios**:

1. **Given** nobody is signed in, **When** the page is opened, **Then** only the sign-in is shown.
2. **Given** nobody is signed in, **When** the data of the map is asked directly, **Then** it is refused.
3. **Given** an upgrade from a version where the map was open, **When** the new version starts, **Then** the map asks to
   sign in, and the upgrade says so in plain words.
4. **Given** a key of the MCP server or of the REST API, **When** an AI agent uses it, **Then** it works as today: the
   keys are not part of this.

---

### User Story 2 - A viewer sees the map, an administrator sees everything (Priority: P1)

A person signs in. If they are a viewer they see the map and nothing else: the other tabs are not offered, and asking for
them directly is refused. If they are an administrator they see the map and the administrator's part.

**Why this priority**: without the two levels, either everyone who may look at the map would also read the
administrators' activity, or the map would be for administrators only.

**Independent Test**: with a viewer's session the map answers and each thing of the administrator's part is refused; with
an administrator's session both answer.

**Acceptance Scenarios**:

1. **Given** a viewer, **When** they open the page, **Then** they see the map, and no tab of the administrator's part.
2. **Given** a viewer, **When** they ask directly for something of the administrator's part, **Then** it is refused, with
   a message that says that they are not an administrator.
3. **Given** an administrator, **When** they open the page, **Then** they see the map and the administrator's part.
4. **Given** the map as a viewer sees it, **Then** it shows what the public map showed before, and nothing of the
   administrator's part.
5. **Given** a signed-in person, **When** they sign out or the session ends, **Then** the page asks to sign in again.

---

### User Story 3 - In Azure, people sign in with Microsoft Entra ID (Priority: P2)

On a server in Azure, a person signs in with their own account of the organisation, with whatever the organisation
asks (a second factor, a managed device). Whoever may sign in to the machine as administrator is an administrator of the
page; every other account of the organisation is a viewer. There is no second list to keep.

**Why this priority**: it is what an organisation in Azure wants. It comes after the first two because they already close
the page with the password, on every server.

**Independent Test**: with a stored sign-in answer of an account that holds the role, the administrator's part answers;
with one of the same organisation without the role, only the map; with one of another organisation, nothing.

**Acceptance Scenarios**:

1. **Given** the Entra sign-in is on, **When** an account of the organisation that holds the role signs in, **Then** it is
   an administrator.
2. **Given** an account of the organisation without the role, **When** it signs in, **Then** it is a viewer.
3. **Given** an account that holds only the role of user of the machine, not of administrator, **When** it signs in,
   **Then** it is a viewer.
4. **Given** an account of another organisation, **When** it signs in, **Then** it is refused.
5. **Given** the Entra sign-in is on, **When** someone gives a user name and a password, **Then** they are not accepted.
6. **Given** an administrator whose role is taken away on the machine, **When** the role is next checked, **Then** they
   become a viewer. The role is checked again at least once an hour.
7. **Given** the role cannot be checked, **When** a person asks for the administrator's part, **Then** it is refused: an
   answer that is missing is never read as "yes".

---

### User Story 4 - Elsewhere, people sign in with a user name and a password (Priority: P2)

On a server that is not in Azure, a person on the server makes the accounts: administrators and viewers, each with their
own name and password. The account made at install stays, as an administrator.

**Why this priority**: the same as the third story, for the other servers.

**Independent Test**: make one account of each kind with the command; each signs in and sees its part; a removed account
no longer signs in.

**Acceptance Scenarios**:

1. **Given** a server with the password sign-in, **When** a person on it adds a viewer, **Then** that account signs in
   and sees the map only.
2. **Given** an existing install, **When** it is upgraded, **Then** the account it had is an administrator, with the same
   password, and there is no viewer until a person makes one.
3. **Given** an account, **When** a person on the server removes it, **Then** it no longer signs in.
4. **Given** many wrong passwords for one account or from one address, **When** more follow, **Then** they are slowed
   down, and the attempts are in the log that the toolkit itself reads.

---

### User Story 5 - A person chooses the way to sign in with one command (Priority: P3)

Whoever installs gives the values of the application registered in Entra ID to one command. It checks them, turns the
Entra sign-in on, and says the address to register. One command goes back to the password.

**Why this priority**: without it the third story needs hand-edited files, and a mistake locks everyone out.

**Independent Test**: run the command with test values and see the way to sign in change; run the opposite and see the
password back.

**Acceptance Scenarios**:

1. **Given** the values of the registration, **When** the person runs the command, **Then** it checks them, stores them,
   says which address to add to the registration, and the page asks for Entra ID.
2. **Given** values that are wrong or incomplete, **When** the person runs the command, **Then** nothing changes and the
   command says what is missing.
3. **Given** the Entra sign-in is on and Microsoft's sign-in is broken, **When** a person on the server runs the command
   to go back, **Then** the password sign-in works again with the accounts it had.

---

### Edge Cases

- A page shown on a screen in a room, or embedded in another site, relied on the open map: after the upgrade it shows
  the sign-in. The upgrade note says it first, and there is no setting that opens the map again.
- Microsoft's sign-in does not answer: nobody can enter, map included. A person on the server can go back to the
  password with the command.
- Someone opens a link to a tab without being signed in: after the sign-in they land on that tab if they may see it, on
  the map if they may not, and never on an address outside the page.
- A sign-in answer is replayed, or was made for another application: refused.
- Two people use one browser one after the other: signing out leaves nothing of the first for the second.
- The alerts and the watch do not depend on the sign-in: they go on when nobody can sign in.
- The page's own health check, which says only that the service is alive, stays open: it carries no data.
- A viewer must not learn from an error, a count or a timing what the administrator's part holds.

## Requirements *(mandatory)*

### Functional Requirements

**The rule**

- **FR-001**: Without a signed-in person, the page MUST show nothing but the sign-in, and everything it reads MUST be
  refused. Only the check that the service is alive stays open.
- **FR-002**: A signed-in person MUST see the map. It MUST show what the public map showed before this feature.
- **FR-003**: Only an administrator MUST see the administrator's part. To a viewer its tabs MUST NOT be offered, and a
  direct request MUST be refused.
- **FR-004**: The keys of the MCP server and of the REST API MUST work as today. This feature gives no access to an AI
  agent and takes none away.
- **FR-005**: There MUST be no setting that opens the map without a sign-in.

**Sessions**

- **FR-006**: A session MUST end after a time limit, at most eight hours, and on sign-out.
- **FR-007**: After the sign-in a person MUST come back only to an address of the page itself.
- **FR-008**: The service MUST log who signed in and when, by account name, whether as viewer or administrator, and each
  refusal with its reason. It MUST NOT log a password or a token.

**The Entra sign-in**

- **FR-009**: With the Entra sign-in on, only accounts of the organisation that owns the registration MUST be accepted.
- **FR-010**: An account is an administrator only if it holds the Azure role that lets a person sign in to the machine
  as administrator. The page keeps no list of its own. The role of user of the machine MUST NOT be enough.
- **FR-011**: The role MUST be checked at sign-in and again at least once an hour. When it cannot be checked, the person
  MUST be treated as a viewer.
- **FR-012**: With the Entra sign-in on, a user name and a password MUST NOT be accepted.
- **FR-013**: The server MUST NOT create or change anything in Microsoft Entra ID or in Azure. A person registers the
  application and gives the role; the server only reads whether a person has it.
- **FR-014**: Any secret of the registration MUST be stored like the toolkit's other secrets: readable only by the
  service, never printed, never logged.

**The password sign-in**

- **FR-015**: With the password sign-in, a person on the server MUST be able to add, remove and list accounts of two
  kinds, administrators and viewers, and to change a password.
- **FR-016**: Passwords MUST be stored hashed, never in clear, and never printed after the moment they are made.
- **FR-017**: After an upgrade, the account that existed MUST be an administrator with the same password.
- **FR-018**: Repeated wrong passwords MUST be slowed down, and MUST be written where the toolkit's own watch reads them.

**Choosing and telling**

- **FR-019**: A person MUST be able to turn the Entra sign-in on and off with one command on the server, which checks the
  values before it changes anything. Turning it off brings the password sign-in back.
- **FR-020**: The upgrade MUST say, when it runs, that the map now asks to sign in.
- **FR-021**: The guide and the changelog MUST say that the map is no longer open, what an administrator of Entra ID has
  to do, and how to get back in when the sign-in is broken.

### Key Entities

- **Person**: an account name, viewer or administrator, how they signed in.
- **Session**: who, since when, until when; ended by time or by sign-out.
- **Account** (password sign-in): a name, a hashed password, viewer or administrator.
- **Registration** (Entra sign-in): the organisation, the application, its credential.
- **Entry in the log**: account, time, signed in as what, or refused and why.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: In the tests, every request made without a session, to the page or to anything it reads, returns no data:
  none passes.
- **SC-002**: In the tests, every request of a viewer to the administrator's part is refused: none passes.
- **SC-003**: A person who signs in reaches the map in under one minute from opening the page.
- **SC-004**: A viewer sees on the map exactly what anyone saw on it before this feature.
- **SC-005**: With the Entra sign-in, after the role is removed on the machine, the person stops seeing the
  administrator's part within one hour, with no action on the server.
- **SC-006**: A person follows the guide and turns the Entra sign-in on in under fifteen minutes, once the application is
  registered.
- **SC-007**: After an upgrade, the administrator who had a password still enters with it, at the first try.
- **SC-008**: In no log line, page or answer does a password, a token or the registration's secret appear.

## Assumptions

- "The map is public" means: for every person who signed in, not for administrators only. It does not mean without a
  sign-in.
- With the Entra sign-in, every account of the organisation may sign in and is a viewer. If the organisation wants fewer
  people to see the map, it restricts the application in Entra ID.
- With the password sign-in there are two kinds of accounts, because "the other users see only the map" needs someone who
  is not an administrator. A person on the server makes them.
- The Entra sign-in is for a machine in Azure: the administrator's role exists only there. It is a setting of its own,
  turned on by a person. With the [Azure-only mode](../004-azure-only-mode/spec.md) on, the guide recommends it.
- **Not verified yet**: how the server learns that a person who signed in to a web page holds that Azure role on the
  machine. It is a role of Azure, not of Entra ID, so it is not in the sign-in itself. The plan must check it on
  Microsoft's documentation before anything is built, with the least permission, and with no long-lived secret on the
  machine where that is possible.
- The page has a name and a certificate that browsers accept, and the people who enter can reach it. Opening the
  machine's firewall to them is a person's decision, outside this feature.
- This is a change that people notice: the version's number says so, and the map of an existing install closes at the
  upgrade.
- The page only reads. This feature adds no action that can be taken from it.
- No customer's or tenant's name is written in the repository.
