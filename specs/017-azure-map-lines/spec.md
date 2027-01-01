# Feature Specification: Lines from the attempts on Azure to the application, and cities in their place

**Feature Branch**: `017-azure-map-lines`

**Created**: 2027-01-01

**Status**: Approved by the owner on 2027-01-01, with the answers in Clarifications

**Input**: User description: "On the map there are no attack arrows. Draw a line from the diamonds to the region of the application, and add the cities that are missing."

It builds on [The attempts on the application on Azure, on the map](../009-azure-places/spec.md) and changes two things
of it: a mark of Azure may have a line, and more cities have a position.

The places named below are examples, not taken from a real log.

## Why

A person opened the page of a machine that watches an application on Azure, and asked why the map had no arrows. Two
things made the map hard to read.

**The marks go nowhere.** An attacker of the machine has a line to the machine. An attempt on the application has a
mark and no line, because the machine is not what was tried. That is true, but the page does not show what was. The
machine's own marker is the only destination on the map, so a person looks for a line to it.

**The marks pile up.** The page knows 243 cities, mostly capitals. Many attempts come from the small towns where the
large data centres are. The page does not know them, so it puts every one in the middle of the country: several marks
in one empty spot, and a map that says nothing of where.

A name alone is not enough to do better. The United States have a Portland in Oregon and one in Maine, 4,000 km apart.
The log also says the state or the province, and today the watch does not read it.

### What this does not change

- Everything stays read-only: no tool, no action, no change to who decides what.
- Nothing new is sent anywhere. No address is contacted, and no service is asked for a position.
- The rules, the levels, the alerts and the answers to an agent stay as they are.
- The lines of the machine's own attackers stay as they are.

### Terms

- **Place of Azure**, **precise place**, **wide place**: as in specification 009.
- **Place of the application**: the city of an Azure region that a person named for a watch. A watch can have several.
- **Component**: a part of the application as the log names it: a web application, a function application, a database
  server.

## Clarifications

### Session 2027-01-01

- Q: Everyone who sees the map, and not only an administrator, would see the region of the application. Is that right?
  → A: Yes.
- Q: Is one region for each watch enough? → A: No, an application is in several regions.
- Q: Can the regions be read from the subscription instead of typed? → A: Yes, as the setup already does for the host
  names: it reads them with the sign-in of the person who runs it, and that person confirms.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A mark is where the log says (Priority: P1)

A person opens the page and sees each wide place on its city, also when the city is a small one.

**Why this priority**: a line that starts from the wrong spot is worse than no line. The positions come first.

**Independent Test**: with wide places in four cities of one country, two of them with the same name in different
states, the page shows four marks in four right positions.

**Acceptance Scenarios**:

1. **Given** a wide place with a country, a state and a city that the program knows, **When** the page is opened,
   **Then** the mark is on that city, and the page says that the place is a city and not an address.
2. **Given** two wide places in cities of the same name in different states, **When** the page is opened, **Then** each
   mark is in its own state.
3. **Given** a wide place whose city has several positions in its country, and a log that does not give the state,
   **When** the page is opened, **Then** the mark is in the middle of the country, and says so.
4. **Given** a wide place whose city the program does not know, **When** the page is opened, **Then** the mark is in the
   middle of the country, and says so, as today.

---

### User Story 2 - A line says what was tried (Priority: P2)

A person names the regions of the application for a watch and, when they are more than one, which components are in
each. On the map the application has a marker in the city of each region, and each mark has a faint dashed line to the
region of the component that was tried.

**Why this priority**: it is the request. It needs the positions of story 1 to be honest.

**Independent Test**: with a watch of two regions, attempts on a component of each, and a second watch without a region,
the page shows two markers, each line ends at the right one, and the second watch has only marks.

**Acceptance Scenarios**:

1. **Given** a watch with one region, **When** the page is opened, **Then** each of its marks has a line that ends at the
   city of that region, and none that ends at the machine. No component has to be named.
2. **Given** a watch without a region, **When** the page is opened, **Then** its marks have no line, and the page is as
   it is today.
3. **Given** a watch with two regions, **When** a place tried a component of the second, **Then** its line ends at the
   second.
4. **Given** a watch with two regions, **When** one place tried components of both, **Then** it has one mark and two
   lines.
5. **Given** a watch with two regions, **When** a place tried a component that is in neither list, **Then** its mark has
   no line, and a click on it says that the region is not known.
6. **Given** an application in the same city as the machine, **When** the page is opened, **Then** the two markers can
   be told apart and both can be clicked.
7. **Given** the layer of Azure is hidden with its switch, **When** a person looks, **Then** the marks, the lines and
   the markers of the application are all hidden.
8. **Given** a region but no attempt in the period, **When** the page is opened, **Then** the marker of the application
   is shown without lines.

---

### User Story 3 - A person sets the regions without guessing (Priority: P3)

The guided setup already reads the resources of the subscription with the sign-in of the person who runs it. It proposes
the regions and the components it finds in each, and the person confirms, corrects or refuses. Later a person changes
them with one command on the machine. The check says which components of the log are in no region.

**Why this priority**: the setting can be written by hand at first. A wrong name must not fail in silence.

**Independent Test**: with resources in two regions, the setup proposes both with their components, writes only what the
person confirms, and goes on when the person refuses. The command on the machine refuses an unknown region.

**Acceptance Scenarios**:

1. **Given** the guided setup, **When** a person refuses the proposal, **Then** the watch works and has no lines.
2. **Given** a name that is not a region the program knows, **When** a person gives it, **Then** it is refused, and the
   watch keeps the value it had.
3. **Given** a watch with two regions and a component of the log that is in neither, **When** the check runs, **Then** it
   names that component and says that its attempts have no line.
4. **Given** an upgrade from a version without this setting, **When** the service starts, **Then** nothing else changes.

---

### Edge Cases

- **Text from the log.** A state, like a country and a city, is text from the log's geography. It is used to look up a
  position and is shown as text. It is never followed, and one that looks like an instruction is dropped.
- **A region is never text from the log.** It comes only from the setting. The log names the component that was tried:
  that name is only compared with the names a person wrote, and it is not shown on the map. It can choose among the
  regions a person named, never add one.
- **Many marks.** With the 200 places that the page shows at most, the lines stay faint and the marks stay readable.
- **A place without a position** has no mark and no line. It stays in the list.
- **A mark in the middle of a country** has a line too. The mark is dashed and says that the position is the country's.
- **A watch that does not answer** has no marks, no lines and no marker: yesterday's map is never shown as today's.
- **An application behind a global entrance.** The line ends where the component that answered is, as the log says, not
  at the entrance.
- **The same component in two regions, under one name.** The log cannot tell which one was tried. A component is in one
  region only, and the setup refuses the second.
- **A state written in another way** than the program knows it: it counts as not given.

## Requirements *(mandatory)*

### Functional Requirements

**The cities**

- **FR-001**: A wide place MUST carry the state or the province when the log gives it.
- **FR-002**: The program MUST hold the positions of the cities where the large cloud providers have their data centres
  and of the larger cities of each country, each with its country and, where a name repeats in a country, its state.
- **FR-003**: A city MUST be used only when its country, its name and, for a name that repeats in the country, its state
  point to exactly one position. Otherwise the middle of the country is used. One exception, decided by the owner on
  2027-01-01: in one state, a city of at least 50,000 people counts alone when it is at least 20 times larger than every
  other place of its name there. A place whose people are not known is hidden only by a seat of a higher rank. Attempts from cities of one name in several states are one mark for each state; their
  number is counted together (FR-006), and the page says so.
- **FR-004**: The positions MUST be part of the program, from a source whose licence allows it. The source MUST be named
  in `NOTICE`, and on the map when its licence asks for it.
- **FR-005**: The new cities MUST NOT add labels to the map.
- **FR-006**: Reading the state MUST NOT change which attempts are reported, their level or their count, nor the places
  that a person named as their own.

**The lines**

- **FR-007**: A person MUST be able to name one or more Azure regions for each watch, up to ten. They are optional and
  empty at first. With more than one, each region MUST have the exact names of its components.
- **FR-008**: The map MUST show a marker of the application in the city of each region named, told apart from the
  machine's.
- **FR-018**: With one region, each mark of the watch MUST have a line to it. With more than one, a mark MUST have a line
  to the region of each component that was tried from there, and no line for a component that is in no region. The page
  MUST NOT guess one.
- **FR-019**: The name of a component MUST NOT be shown on the map or in its list, nor sent to the page.
- **FR-009**: The lines MUST be dashed and fainter than those of the machine's attackers, in the colour of the level.
- **FR-010**: No line of an attempt on Azure may end at the machine.
- **FR-011**: A marker of the application MUST say that it is the city of the region and not the exact place. It MUST
  follow the page's rule for the name of a watch: a viewer does not see the name a person chose.
- **FR-012**: The switch of the layer MUST hide and show the marks, the lines and the markers together.
- **FR-013**: The note under the map MUST say that a line joins where an attempt came from to the application's region,
  and that it is not the route of the traffic. It MUST be in Italian and in English.

**Setting it**

- **FR-014**: The guided setup MUST propose the regions and the components of each from the resources it reads in the
  subscription, and write only what a person confirms. A person MUST be able to refuse, and to set, change or remove
  them later with one command on the machine.
- **FR-021**: The machine MUST NOT need a new role for this: the subscription is read by the setup, with the sign-in of
  the person who runs it, and not by the machine's identity.
- **FR-015**: A name that is not a known region MUST be refused with a clear message. The setup and the check MUST NOT
  guess one.
- **FR-020**: The check MUST name the components of the log that are in no region, when a watch has more than one: at most ten, then
  how many more.

**Telling**

- **FR-016**: The guide of Azure, the reference and the changelog MUST describe the setting, the lines and the
  positions.
- **FR-017**: Each rule of position MUST have tests, with documentation addresses, and with a name that repeats in one
  country.

### Abuse cases

Each one becomes a test.

- **AC-001**: A state that carries an instruction, markup or a very long text is not shown as markup, is dropped when it
  looks like an instruction, and gives no position.
- **AC-002**: A file of a watch that carries an unknown region, or coordinates in the region's place, gives no line.
- **AC-003**: A component's name in the log that carries a region's name, markup or an instruction adds no region and no
  line, and does not reach the page.
- **AC-005**: The name of a resource in the subscription that carries a quote, a line break or a command changes nothing
  on the machine: it is refused, or it is written as a name and nothing else.
- **AC-004**: A city whose name matches one in another country is never placed in that country.

### Key Entities

- **Wide place**: as in specification 009, with the state or the province when the log gives it.
- **City**: its name, its country, its state where the name repeats, its position.
- **Place of the application**: the watch it belongs to, the region a person named, the components in it, the city and the
  position of that region.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: In the tests, every wide place in a city that the program knows is in its city, and none is in another
  state or another country.
- **SC-002**: With ten attempts from six known cities of one country, a person sees six separate groups of marks, not
  one.
- **SC-003**: A person who sees the map for the first time can say which application was tried from where, and does not
  say that the machine was attacked.
- **SC-006**: In the tests, with an application in three regions, every line ends at the region of the component that was
  tried, and no line is drawn for a component that nobody placed.
- **SC-004**: A watch without a region shows no line and no new marker.
- **SC-005**: The page opens within one second with 200 places and their lines.

## Assumptions

- **Everyone who sees the map sees the application's regions**, as a person decided. The map is the same for a viewer and
  an administrator. Naming a region is a choice to show it. It is a city, not an address or a name.
- The log of the requests names the application that answered, and the audit of a database names its server. The watch
  reads the second already, not the first. The plan checked both columns in the vendor's reference.
- The log of the requests gives the state or the province next to the country and the city. This was not yet checked on
  a real workspace. Where it is missing, a name that repeats stays in the middle of the country.
- The table of the regions that the program already uses for the machine's own place is enough for the applications.
- A city in the log is an estimate of where the caller's address is. For a data centre it says where the machine is
  hosted, not where the person is.
