# Feature Specification: A private way in for an application

**Feature Branch**: `011-private-way-in`

**Created**: 2026-12-31

**Status**: Draft

**Input**: User description: "The organisation chose a private endpoint for the application that will call Intrusion Sentinel's MCP server on the machine on Azure. Build the two parts that are missing: the install publishes the MCP server on the machine itself, only for the address ranges a person gives; and the template of the machine gets an optional private way in through Azure Private Link, off by default."

It adds to [The Azure-only mode](../004-azure-only-mode/spec.md) and to the guide
[Protecting the machine on Azure](../../docs/azure/architecture.md), which describes this private way as a design that
the template does not create yet. It changes who can reach the machine, so a person approves it before anything is
built.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - The install publishes the MCP server (Priority: P1)

An administrator installs Intrusion Sentinel on a machine that has no web site of its own, such as the machine the
template creates. Today the install ends by printing a block of web-server settings to add by hand, and the machine
answers nobody until a person writes a whole site around that block. The administrator instead asks the install to
publish the MCP server and the API, and names the address ranges that may call it. After the install, a caller inside
one of those ranges reaches the MCP server over HTTPS and must still show a key; every other caller is refused before
the server sees the call.

**Why this priority**: Without a site on the machine, neither the public way (`allowedHttpsSources`) nor the private one
leads anywhere. It is useful alone: it replaces a step done by hand, where a mistake opens the server to everyone.

**Independent Test**: On a clean machine, run the install with the request and one range. From an address in the range,
a call with a valid key gets an answer and a call without a key is refused by the server. From an address outside the
range, every call is refused by the web server. Run the install again without changes: nothing is different.

**Acceptance Scenarios**:

1. **Given** a machine with no web site, **When** the administrator installs with the request to publish and one or
   more address ranges, **Then** the MCP server and the API answer over HTTPS under `/intrusion-mcp/` to callers in
   those ranges, and to nobody else.
2. **Given** the published site, **When** a caller in a range sends a call without a valid key, **Then** the call is
   refused exactly as it is today: the range is never enough alone.
3. **Given** the published site, **When** a caller asks for any path other than `/intrusion-mcp/`, **Then** nothing of
   the server, the page or the machine is served.
4. **Given** an install without the request, **When** it ends, **Then** the machine is as it is today: no new site, no
   new open port, and the same printed block.
5. **Given** the published site, **When** the administrator installs again with other ranges, **Then** the new ranges
   replace the old ones; **When** they ask to remove the site, **Then** it is removed and nothing else changes.
6. **Given** a machine where the customer already serves a site of their own on the same port, **When** the
   administrator asks to publish, **Then** the install changes nothing of that site, says plainly that it did not
   publish and why, and still prints the block to add by hand.
7. **Given** a request with a range that is not an address or a network, or with no range at all, **When** the install
   starts, **Then** it stops before changing anything and names what is wrong. "Everyone" is never an accepted range.

---

### User Story 2 - The template creates the private way in (Priority: P2)

Whoever owns the machine's resource group wants an application in another network of the organisation to reach the
MCP server without any port open to the internet. They turn on one parameter of the template. The template then creates
the pieces of the private way on the machine's side, and gives back the name that the application's owner needs to ask
for a connection. Each connection waits until a person on the machine's side approves it.

**Why this priority**: It is the organisation's chosen way, but it needs User Story 1 to lead anywhere, and the
application's side is done by other people.

**Independent Test**: A person runs the preview of the deployment with the parameter off and sees no change from today;
with the parameter on, the preview lists only the new pieces of the private way. After a real deployment by a person, a
private endpoint in another network asks to connect, stays waiting, and works only after a person approves it.

**Acceptance Scenarios**:

1. **Given** the parameter off (the default), **When** a person previews or runs the deployment, **Then** the template
   creates exactly what it creates today.
2. **Given** the parameter on, **When** a person runs the deployment, **Then** the machine's network has a private way
   in for port 443 only, and the deployment gives back the identifier to use for a private endpoint.
3. **Given** the private way, **When** someone asks to connect a private endpoint, **Then** the connection waits for a
   person's approval; nothing is approved by itself, and only the subscriptions that were given the right can find the
   service at all.
4. **Given** the private way, **When** a person looks at what is open to the internet, **Then** it is what it was
   before: this feature adds no public rule and no public address.
5. **Given** the private way, **When** the machine reads the logs or sends an alert, **Then** it still goes out as
   before.
6. **Given** the private way, **When** Azure checks that the machine is alive, **Then** the check needs no key and
   receives nothing about the server, its version or its data.

---

### User Story 3 - The guides say what is built (Priority: P3)

A reader of the guide must tell at once what the template and the install do today from what a person still adds. The
guide's table moves the built pieces to the column of the template, the steps to publish and to turn on the private way
are written where a person looks for them, and the parts that were not tried on a real subscription are still called
untried.

**Why this priority**: The rule of the project is that the documentation follows the behaviour; it is last only because
it describes the other two.

**Independent Test**: A person who never saw the feature follows the guide and reaches a published site, and, with the
private way on, an approved connection, without reading the code.

**Acceptance Scenarios**:

1. **Given** the delivered feature, **When** a reader opens the guide of the machine on Azure, **Then** the table "What
   the template creates, and what you add" has the load balancer, the private service and the published site on the
   template's and the install's side, and the application's side still by hand.
2. **Given** a part that no person tried on a real subscription, **When** the guide describes it, **Then** it says so.

---

### Edge Cases

- The ranges a person gives include the public internet as a whole (`0.0.0.0/0`, `::/0`): refused.
- The machine has no certificate that the caller accepts: the site uses the certificate the install already makes for
  the machine, or one that a person names; a certificate for a given name and its renewal are another specification.
- The web server on the machine was installed by the customer with settings the install does not know: the install
  checks the whole configuration before it turns the new site on, and takes the site away again if the check fails.
- The private way is on but the site is not published: the health check says the machine is not ready, and no call
  passes. The guide says to publish first.
- Behind the private way every caller has the same private address: the key, not the address, says who calls, and each
  key is counted alone. A trial from the lab cannot be judged through this way (said in the guide already).
- A connection stays silent: it is closed on the machine's side well before the five minutes after which the private
  way drops it without a word.
- The parameter is turned off after it was on: the pieces of the private way are no longer in the template; the guide
  says that a person removes them, because the deployment does not delete what it no longer names.
- An older machine already deployed from the template: turning the parameter on must not replace or restart the
  machine.

## Requirements *(mandatory)*

### Functional Requirements

**Publishing on the machine**

- **FR-001**: The install MUST publish the MCP server and the API under `/intrusion-mcp/` over HTTPS on port 443 only
  when a person asks for it and gives at least one address range.
- **FR-002**: The published site MUST let in only the given ranges and refuse every other address before the call
  reaches the server.
- **FR-003**: The install MUST refuse a request whose ranges are missing, malformed, or cover the whole internet, before
  it changes anything.
- **FR-004**: The published site MUST serve nothing but `/intrusion-mcp/`: not the monitoring page, not a default page,
  not the web server's name and version.
- **FR-005**: The key check MUST stay as it is: a call from an allowed range without a valid key is refused by the
  server.
- **FR-006**: The site MUST pass the caller's address on to the server, as the printed block does today.
- **FR-007**: The site MUST close a connection that stays idle well before five minutes.
- **FR-008**: Publishing MUST be idempotent: the same request twice gives the same machine; new ranges replace the old
  ones.
- **FR-009**: A person MUST be able to remove the published site alone, leaving everything else as it is.
- **FR-010**: The install MUST NOT change, replace or remove a site that it did not write. If another site already
  holds the port in a way that conflicts, it MUST NOT publish, MUST say why, and MUST still print the block.
- **FR-011**: The install MUST check the web server's whole configuration before turning the site on, and MUST take the
  site away if the check fails, saying what the web server answered.
- **FR-012**: Without the request, the install MUST leave the machine as it does today.
- **FR-013**: The machine's own check of the setup (`xrc-check`) MUST say whether the site is published and for which
  ranges, without printing any key.

**The private way in the template**

- **FR-014**: The template MUST have one parameter for the private way, off by default. Off, the template MUST create
  exactly what it creates today.
- **FR-015**: On, the template MUST create on the machine's side everything Azure Private Link needs to reach port 443
  of the machine, and nothing for any other port.
- **FR-016**: The private service MUST be findable only by the subscriptions that were given the right, and MUST approve
  no connection by itself.
- **FR-017**: The template MUST give back the identifier a private endpoint needs.
- **FR-018**: The private way MUST add no public address and no rule that lets the internet in.
- **FR-019**: The machine MUST keep its way out, so that the watch and the alerts go on working.
- **FR-020**: The health check of the private way MUST need no key and MUST receive no content of the server.
- **FR-021**: The template MUST give no role to anyone, as today.
- **FR-022**: Turning the parameter on for a machine that exists MUST NOT replace or restart that machine.
- **FR-023**: The addresses that the private way uses to reach the machine MUST be known before the deployment, so that
  a person can give them to the install as the range to let in.

**People and agents**

- **FR-024**: Only a person previews and runs a deployment on Azure and approves a connection. An AI agent MUST NOT do
  either, and the feature gives it no tool for it.
- **FR-025**: The feature MUST NOT add or change an MCP tool, a key role, or what an agent may do.

**Documentation**

- **FR-026**: The guides and the reference MUST describe the request to publish, its removal, the parameter, the
  approval of a connection and the removal of the private way; the guide's table MUST show what is built.
- **FR-027**: What no person tried on a real subscription MUST be said to be untried.

### Key Entities

- **Published site**: the part of the machine's web server that this feature writes: one path, a list of allowed
  ranges, a certificate. Written and removed only by the install.
- **Allowed ranges**: the addresses and networks a person names. Never the whole internet.
- **Private way**: the pieces on the machine's side of Azure Private Link, created by the template only when asked.
- **Connection request**: an application's request to use the private way. It waits for a person.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: On a clean machine, a person publishes the MCP server with one command and no file edited by hand.
- **SC-002**: From an address outside the allowed ranges, 100% of calls are refused before they reach the server.
- **SC-003**: From an allowed range, 100% of calls without a valid key are refused.
- **SC-004**: With the request absent and the parameter off, the machine and the preview of the deployment show no
  difference from the version before this feature.
- **SC-005**: With the parameter on, the number of ports and addresses open to the internet is the same as before.
- **SC-006**: No connection through the private way works before a person approves it.
- **SC-007**: A person who follows only the guide reaches a published site in under 15 minutes, and knows which parts
  were tried on a real subscription and which were not.

## Assumptions

- The machine runs the web server the install already uses for the monitoring page; the published site is one more
  site of that web server.
- A certificate for a name that callers accept, and its renewal, belong to a later specification. Until then the site
  uses the certificate the install makes for the machine, or one a person names by its files.
- The application's side (the private endpoint, the virtual network integration, the private DNS record) is done by the
  application's owner and is outside this feature.
- A way in for the monitoring page, and learning the caller's real address behind the private way, are outside this
  feature.
- No one in this project deploys to Azure from an agent's session: the template is checked as text, and a person runs
  the preview and the deployment. Until a person does, the private way stays "untried" in the guide.
- A key that only reads, for the application, is added with the install's `--read-key` option, delivered apart from
  this feature.
