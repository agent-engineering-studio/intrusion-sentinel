# Feature Specification: A person's ban is lifted only by a person

**Feature Branch**: `feat/unblock-person-decides`

**Created**: 2026-12-26

**Status**: Draft

**Input**: User description: "When an agent asks to unblock an address, the decision depends on who decided the active ban. A ban the agent decided alone is removed by the agent alone, as today. A ban a person decided (block-network, or block-address when the address was seen only in packets) is not removed: the unblock request waits for a person with xrc-actions approve or reject. The web service and the root executor must both enforce this. A person's xrc-actions undo keeps working. Define what happens when both an agent's ban and a person's ban are active on the same address. The answer to the agent, the action list, the investigation's actions[], A2A and docs/reference.md must say who decides. Existing bans and requests keep working after an upgrade."

## Why

An AI agent reads text written by attackers. Today an agent that holds the main key can remove, alone, a ban that a person
approved. An attacker who manages to mislead the agent could be let back in, against that person's decision.

### Terms

- **Agent's ban**: a ban that an agent asked for and that was applied without a person.
- **Person's ban**: a ban that a person decided. Either a person approved it (every `block-network`, and a `block-address`
  for an address seen only in packets, whose source can be forged), or it is a **hand-made ban**.
- **Hand-made ban**: a ban that a person put directly on the server, without an agent's action.
- **Automatic ban**: a ban that CrowdSec decided by itself. It is neither an agent's nor a person's ban.
- **A ban covers an address** when it is on that address or on a network that contains it.
- **Active**: applied, not undone and not expired.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - An agent cannot lift a person's ban (Priority: P1)

An administrator approved the ban of an attacker's network. Later an agent, misled or simply wrong, asks to unblock one of
its addresses. The ban stays in force, and the request waits until a person decides.

**Why this priority**: this is the gap to close. Alone, it already gives the whole protection.

**Independent Test**: approve a network ban, ask to unblock an address in it with the main key, and check that the ban is
still in force and that the request is waiting.

**Acceptance Scenarios**:

1. **Given** an active network ban that a person approved, **When** an agent asks to unblock an address it covers, **Then**
   the ban stays in force and the request is shown as waiting for a person.
2. **Given** an active address ban that a person approved because the address was seen only in packets, **When** an agent
   asks to unblock it, **Then** the ban stays in force and the request waits for a person.
3. **Given** a waiting unblock request, **When** a person approves it, **Then** the ban is removed, and the record shows who
   approved it and which bans were removed.
4. **Given** a waiting unblock request, **When** a person rejects it, **Then** the ban stays in force until its normal end.
5. **Given** a request that the web service accepted as the agent's alone, **When** the executor finds that a person's ban
   covers the address, **Then** it removes nothing, and the request now waits for a person, with the reason.

---

### User Story 2 - An agent still corrects its own ban (Priority: P2)

An agent banned an address by mistake and asks to unblock it. Nobody has to step in.

**Why this priority**: quick correction of an agent's own mistakes is what makes its bans low risk. It must not get worse.

**Independent Test**: let an agent ban an address alone, then ask to unblock it, and check that the ban is gone without a
person.

**Acceptance Scenarios**:

1. **Given** an active agent's ban and no person's ban covering the address, **When** an agent asks to unblock it, **Then**
   the ban is removed without a person, as fast as today.
2. **Given** no active ban covers the address, **When** an agent asks to unblock it, **Then** the request is refused with
   that reason, as today.
3. **Given** an address that an agent banned, unblocked and banned again, **When** an agent asks to unblock it, **Then** the
   request is judged on the ban active now, and is not answered with the earlier, finished request.

---

### User Story 3 - Two bans on the same address (Priority: P2)

An agent's ban and a person's ban both cover an address. The stricter rule wins: a person decides the whole request.

**Why this priority**: without a clear rule, the agent's own ban could become a way around the person's.

**Independent Test**: have both bans active, ask to unblock, and check that both stay until a person decides.

**Acceptance Scenarios**:

1. **Given** an agent's ban on an address and a person's ban on its network, **When** an agent asks to unblock the address,
   **Then** neither ban is removed and one request waits for a person.
2. **Given** that request, **When** a person approves it, **Then** every active ban put by an action that covers the address
   is removed, and the record names each one.
3. **Given** that request, **When** a person rejects it, **Then** both bans stay in force.
4. **Given** both bans, **When** a person undoes only the agent's ban, **Then** the person's ban is still in force.
5. **Given** an agent's ban and a hand-made ban on the same address, **When** an agent asks to unblock it, **Then** neither
   ban is removed and the request waits for a person.

---

### User Story 4 - Everyone sees who decides, and why (Priority: P3)

The agent, and the person who reads the list of actions, can tell before and after a request who decides it.

**Why this priority**: the protection works without it, but an agent that does not know would promise the wrong thing.

**Independent Test**: in each place that shows actions, compare who decides an unblock for an agent's ban and for a person's
ban.

**Acceptance Scenarios**:

1. **Given** a person's ban covers an address, **When** an agent investigates it, **Then** the unblock option says that a
   person decides and why.
2. **Given** a request that waits, **When** the agent receives the answer, **Then** the answer says that nothing has changed
   and gives the command that a person runs.
3. **Given** a request that waits, **When** a person lists the actions on the server, **Then** they see each ban that an
   approval would remove, with the whole network when it is a network, and the commands to approve or reject.

### Edge Cases

- **The person's ban ends while the request waits.** Approving removes whatever covered ban is still active; if none is, the
  request is closed with that reason and nothing else changes.
- **A person bans the network after an agent's unblock was accepted, before it is applied.** The check at the moment of
  applying wins: nothing is removed, and the request waits for a person.
- **The network was banned because of another address in it.** It still covers this address, so a person decides.
- **The same unblock is asked again while one waits.** The waiting request is returned; no second one is created.
- **The web service's data is wrong or was tampered with.** It cannot turn a person's ban into an agent's ban.
- **It is not clear who decided a ban** (a damaged or missing record). It counts as a person's ban. If the ban
  names an action that the record does not confirm, the request waits; it is not refused.
- **Agent actions are switched off.** New requests are refused, as today. A person can still decide those that wait. When the
  bans that agents put are removed all at once, no person's ban goes with them.
- **Only a hand-made ban covers the address.** The request is refused, as today: agents may ask to lift only what an action
  put. The answer says that a person can lift the ban on the server.
- **The bans active on the server cannot be read** when the request is applied. Nothing is removed, and the request waits for
  a person.
- **CrowdSec also banned the address by itself.** The automatic ban does not make a person decide. What an unblock does to it
  stays as today.

## Requirements *(mandatory)*

### Functional Requirements

**Who decides**

- **FR-001**: When an active ban put by an action covers the address, and at least one of the active bans that cover it is a
  person's ban (hand-made bans included), an agent's unblock request MUST wait for a person, and no ban may be removed before
  that person approves.
- **FR-002**: When an agent's ban covers the address and no person's ban does, an agent's unblock request MUST be applied
  without a person.
- **FR-003**: When no active ban put by an action covers the address, the request MUST be refused with the reason, even if a
  hand-made ban covers it.
- **FR-004**: When it cannot be established who decided a ban, or which bans are active, a person MUST decide.

**Enforcement**

- **FR-005**: The rule MUST be applied both when the request is accepted and again, independently, when it is applied.
- **FR-006**: The check at the moment of applying MUST rely on the record of decisions that only the privileged executor can
  write and on the bans really active on the server, never on what the web service says about the ban.
- **FR-007**: If the two checks disagree, the stricter one MUST win. When the second check finds a person's ban, no ban is
  removed and the same request MUST wait for a person, with the reason visible to the agent. The agent need not ask again.
- **FR-008**: Removing an agent's ban, in any way (an agent's unblock, a person's undo, or the removal of all agents' bans),
  MUST leave every person's ban that covers the same address in force.

**A person's decision**

- **FR-009**: A person MUST be able to approve or reject a waiting unblock request with the commands already used for the
  other actions.
- **FR-010**: Before deciding, the person MUST be able to see every ban that an approval would remove, and its full extent.
- **FR-011**: An approval MUST remove every agent's and person's ban, hand-made ones included, that covers the address at that
  moment. The record MUST name the person and each ban removed.
- **FR-012**: A person's undo of any ban MUST keep working as today, without a further approval.

**Requests**

- **FR-013**: A repeated request MUST return the waiting one. A finished unblock request MUST NOT be returned as the answer
  to a request about a later ban.

**Visibility**

- **FR-014**: The answer to the agent, the list of actions, the options of an investigation, the agent-to-agent interface,
  the monitoring page and the command on the server MUST all give the same answer about who decides an unblock. If only the
  second check can find a hand-made ban, they MUST all show that a person decides within one minute of that check.
- **FR-015**: The technical reference, the README, the guide to connect Claude, RESPONSIBLE_USE.md, the project's
  constitution and the instructions for AI agents MUST describe the new rule, and the changelog MUST announce it.

**Upgrade**

- **FR-016**: Bans active at the time of the upgrade MUST stay in force, keep their end, and fall under the new rule
  according to who decided them.
- **FR-017**: Requests made before the upgrade MUST stay readable. An unblock request accepted before the upgrade and not yet
  applied MUST follow the new rule.
- **FR-018**: The upgrade MUST NOT require a new key, a new setting or a manual step.

### Key Entities

- **Ban**: what it covers (an address or a network), who decided it, whether an action or a person on the server put it, when
  it ends, whether it is active.
- **Unblock request**: the address, who asked, who decides and why, its state, and the bans it removed.
- **Decision record**: the privileged history of what was approved, applied, rejected or undone, and by whom. It is the only
  proof that an agent decided a ban: a hand-made ban is not in it.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: In 100% of the tested combinations of bans, no person's ban ends early without a person's command, including
  when the web service's data has been altered.
- **SC-002**: An agent's own ban, with no person's ban on the address, is removed within one minute and with no human step, as
  today.
- **SC-003**: A person can see what a waiting request would remove, and decide it, with at most two commands.
- **SC-004**: All the places that show an unblock agree on who decides it, in every tested combination.
- **SC-005**: After an upgrade with active bans and open requests, no ban is lost or shortened, and no manual step is needed.

## Assumptions

- **Hand-made bans count as a person's.** The user chose this on 2026-12-26: otherwise an agent could ban the same address,
  unblock it, and lift the administrator's ban too.
- **Two bans, one decision.** The user asked to define this case. A person decides the whole request, because removing only
  the agent's ban would not let the address back in, and two separate outcomes would be harder to understand.
- The agent may still ask: the request waits, it is not refused. The user chose this on 2026-12-26.
- A waiting unblock request does not expire by itself, like the other requests that wait for a person today.
- Which bans need a person's approval in the first place does not change, nor do the length of bans, the hourly cap, the keys
  and their roles.
- A person learns of a waiting request where they learn of the others today. A new notification is not part of this feature.
- Where the actions' executor is not installed (Docker), every request is still refused, as today.

## Out of Scope

- Whether a web request behind a misconfigured proxy is proof of a real connection. It affects when an agent may ban alone,
  not who may lift a ban, and needs its own specification.
- Letting agents ask to lift an address that only a hand-made ban covers, or an automatic ban.
- Approving from the monitoring page, an interface or an agent: only a person on the server approves.
