# Feature Specification: The attempts on the application on Azure, on the map

**Feature Branch**: `009-azure-places`

**Created**: 2026-12-30

**Status**: Approved by a person on 2026-12-30

**Input**: User description: "I want to see the map of the attacks. The map shows only who attacks the machine of Intrusion Sentinel; I want to see on it the attacks on the application on Azure: the database logins refused, the requests that explore, the SQL injection. On the same page. Where the log hides the address, place the request by its country."

It adds to [Attempts that were refused](../008-refused-attempts/spec.md) and to
[The watch of Azure](../003-azure-log-watch/spec.md). It does not change them.

## Why

The page of Intrusion Sentinel has a map. It shows who attacks **the machine** the toolkit runs on. On Azure that
machine has no open port, so the map stays empty, while the application it watches is tried from three continents.

The watch of Azure knows where those attempts come from: an address, for a database login; a country and a city, for a
request to the application. Today it writes them in a message and in an answer to an agent. A person who opens the page
to see "who is attacking us" finds nothing.

### What this does not change

- Everything stays read-only: no tool, no action, no change to who decides what.
- Nothing is sent to a service outside Azure, and no address of the map is contacted.
- The map of the machine's own attackers stays as it is. The places of Azure are a second layer on it.
- Who may open the page is decided by [Sign-in to the page](../005-entra-page-sign-in/spec.md), not here. Until that is
  built, the places of Azure are shown to whoever sees the rest of the map today.

### Terms

- **Place of Azure**: where an attempt on the application came from, with what was tried and how many times.
- **Precise place**: one that comes from an address. Its position is that of the address.
- **Wide place**: one that comes from a country and a city, because the log hides the address. Its position is the
  city's when the page knows that city, otherwise the middle of the country.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A person sees on the map where the application is tried from (Priority: P1)

A person opens the page and sees, next to the attackers of the machine, the places of Azure: one mark for each place,
with a look of its own so that the two are not confused. A click on a mark says what was tried there, how many times,
when, at which level, and for which watch (production, staging).

**Why this priority**: it is the request.

**Independent Test**: with a watch that holds three signals (refused logins from two addresses, an exploring place of
one country and city, an injection from an address), the page shows four marks of Azure in the right positions, and the
click on each gives the rule, the count and the watch's name.

**Acceptance Scenarios**:

1. **Given** a signal of refused logins with addresses, **When** the page is opened, **Then** the map has one mark for
   each address, up to ten for a signal, at the position of the address.
2. **Given** a signal whose place is a country and a city the page knows, **When** the page is opened, **Then** the mark
   is on that city, and says that the place is a city and not an address.
3. **Given** a signal whose place is a country and a city the page does not know, **When** the page is opened, **Then**
   the mark is in the middle of the country, and says so.
4. **Given** a place whose country is not known either, **When** the page is opened, **Then** it is not on the map: it
   is in the list of user story 2, with "position unknown".
5. **Given** two watches on one machine, **When** the page is opened, **Then** the marks of both are there, and each
   says the name of its watch.
6. **Given** a mark of Azure and a mark of the machine's attackers on the same position, **When** a person looks,
   **Then** the two can be told apart and both can be clicked.

---

### User Story 2 - A person reads the same places as a list (Priority: P2)

Under the map, a list of the places of Azure: the place, what was tried, how many times, the last time, the level, the
watch. It has the places that could not be put on the map too.

**Why this priority**: a map shows where; a person who must act needs what and how much, sorted by level. And a map
with a mark in the middle of a country misleads without the words next to it.

**Independent Test**: the list has one line for each place of the map and one for each place without a position, with
the highest level first.

**Acceptance Scenarios**:

1. **Given** places of several levels, **When** the list is shown, **Then** the highest level is first, and within a
   level the most recent.
2. **Given** a wide place, **When** it is listed, **Then** the line says that the address is hidden by the log.
3. **Given** no place in the period, **When** the page is opened, **Then** the list says that the watch of Azure
   reported no attempt in the period, and names the watches it asked.

---

### User Story 3 - A person knows when the map is not telling everything (Priority: P2)

When a watch of Azure cannot be read, is silent, or does not answer the page, the page says so where the map is. A map
without marks must never be read as "nobody is trying" when it means "nobody is looking".

**Why this priority**: an empty map is the most reassuring thing the page can show, and the most dangerous one when it
is empty for the wrong reason.

**Independent Test**: with one watch that answers and one that does not, the page shows the marks of the first and a
notice that names the second.

**Acceptance Scenarios**:

1. **Given** a watch that does not answer, **When** the page is opened, **Then** a notice names it, and the marks of the
   other watches are shown.
2. **Given** a watch whose source is silent or cannot be read, **When** the page is opened, **Then** the notice says
   which source of which watch is not being watched.
3. **Given** a machine without a watch of Azure, **When** the page is opened, **Then** nothing of Azure is shown, and
   nothing says that something is missing.

---

### Edge Cases

- **Text chosen by the attacker.** The page shows of a place only what the rules wrote themselves and what the log's
  own geography says: the rule, the level, the numbers, the times, the address, the country and the city. Account
  names, programs' names, the names of functions and the fragment of an injection are **not** shown on the map or in
  its list: they stay in the answers of the watch, for who holds its key.
- **A wide place is everyone in a city.** The mark and the line say it. Its level is the one the rule gave.
- **Many places.** At most 200 places of Azure are shown, the highest levels and the most recent first, and the page
  says how many were left out.
- **A position that is wrong.** The position of an address is an estimate. The page says so once, where it explains the
  marks.
- **An address of a private network or of documentation.** It has no position: it is in the list, not on the map,
  except the documentation addresses that the simulated source places.
- **The same address seen by the machine and by Azure.** Two marks, one of each kind: they are two different facts.
- **The period.** The places of Azure follow the period chosen on the page, up to 30 days.
- **A watch added later.** The page shows a new watch without being installed again by hand.

## Requirements *(mandatory)*

### Functional Requirements

**The places**

- **FR-001**: Each watch of Azure MUST give the places of its signals of the period: for each, whether it is precise or
  wide, the address or the country and the city, the rule, the level, the count, the first and the last time.
- **FR-002**: A signal of refused logins MUST give one place for each address it carries, up to ten. A signal of an
  exploring place or of an injection MUST give one place.
- **FR-003**: A rule that reports what the application calls (a host that is not approved, an internal address) gives
  no place: it is not where an attempt came from.
- **FR-004**: The places MUST NOT carry text chosen by who made the attempt: no account name, no program's name, no
  function's name, no fragment of an address of a request.
- **FR-005**: The position of a precise place MUST come from Azure's own function for the place of an address, asked
  to the workspace the watch already reads, or from the file of places the machine already holds. No other service is
  asked.
- **FR-006**: The position of a wide place MUST come from data that is part of the program: the cities the page already
  knows, then the middle of the country.

**The page**

- **FR-007**: The map MUST show the places of Azure as a layer of its own, with a look that tells them from the
  attackers of the machine, and a way to hide and show the layer.
- **FR-008**: A click on a place of Azure MUST show the rule in words, the level, the count, the first and the last
  time, the name of the watch, and whether the place is precise or wide.
- **FR-009**: The page MUST list the places of Azure under the map, the highest level first, with those that have no
  position.
- **FR-010**: The page MUST say, where the map is, which watch does not answer and which source of which watch is not
  being watched.
- **FR-011**: The page MUST show the places of every watch of the machine, and a watch added later, without a person
  changing a file by hand.
- **FR-012**: The page MUST be in Italian and in English, as the rest of it.

**Who sees it**

- **FR-013**: The places of Azure MUST be shown to whoever may see the map of the machine's attackers, and to nobody
  else. When sign-in to the page is built, they follow it.
- **FR-014**: The way the page reads a watch MUST give it the places and nothing else: not the other answers of the
  watch, not its tool for an agent.
- **FR-015**: The setup and the install MUST prepare what the page needs to read each watch, and `xrc-check` MUST say
  whether the page reads each of them.

**Telling**

- **FR-016**: The guide of Azure and the reference MUST describe the layer, what a wide place is, and what is not
  shown.
- **FR-017**: Every new mapping MUST have tests with documentation addresses, and the positions used in the tests MUST
  be those of the simulated source.

### Key Entities

- **Place of Azure**: the watch's name, precise or wide, the address or the country and the city, the position when
  there is one and how it was found (address, city, middle of the country), the rule, the level, the count, the first
  and the last time.
- **State of a watch for the page**: its name, whether it answered, and the sources that are not being watched.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: With the signals of the two days that started specification 008, rewritten with documentation addresses,
  a person who opens the page sees the places of the refused logins, of the exploring place and of the injection,
  without opening Teams or asking an agent.
- **SC-002**: A person tells a place of Azure from an attacker of the machine at first sight, and a precise place from
  a wide one by reading its mark.
- **SC-003**: No text chosen by who made an attempt appears on the map or in its list, in any test.
- **SC-004**: With a watch that does not answer, the page never shows an empty map of Azure without the notice.
- **SC-005**: The page opens in the same time as today, within one second, with 200 places of Azure.

## Assumptions

- The page and the watches of Azure are on the same machine: the page does not read a watch on another machine.
- The cities the page knows are the few hundred it already draws as labels. Most wide places will be in the middle of
  their country until the gateway's log gives the address.
- Azure's function for the place of an address is available in the workspace, as its documentation says. It was not
  yet run from a watch.
- The country of a wide place is written by the log as a name in English. A name the program does not know has no
  position.
- A machine on Azure usually has no attacker of its own on the map: there the layer of Azure is most of the map.
