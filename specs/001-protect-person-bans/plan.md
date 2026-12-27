# Implementation Plan: A person's ban is lifted only by a person

**Branch**: `feat/protect-person-bans` | **Date**: 2026-12-26 | **Spec**: [spec.md](./spec.md)

## Summary

An agent's `unblock` is applied alone only when every ban an action or a person put on the address is an agent's. Otherwise it
waits for `xrc-actions approve`. The web service judges on the bans put by actions; the root executor judges again on the bans
really active in CrowdSec and on its own record, and has the last word.

Research found that the gap is wider than the specification assumed: `cscli decisions delete --ip` also removes the ban on the
**network**. The executor therefore lists the active bans and removes them one by one, by CrowdSec's id.

## Technical Context

**Language/Version**: C# on .NET 10; Bash for the root scripts

**Primary Dependencies**: none new. CrowdSec's `cscli`, already required (measured on 1.8.3)

**Storage**: existing files only: `actions.json` (web service), `decisions.jsonl` (root executor). No format change

**Testing**: xUnit with `FakeHostSystem`; a check in the Docker lab

**Target Platform**: Linux server with systemd; the lab in Docker

**Project Type**: web service (MCP, REST, A2A, page) plus a root command

**Performance Goals**: an agent's own ban removed within one minute, as today

**Constraints**: the executor never trusts `actions.json` about who decided; reading the bans gives up after 20 seconds; after one
failed read in a run, the remaining unblocks of that run wait without another try

**Scale/Scope**: about 10 source files, 2 scripts, 1 lab check, the documents listed below

## Constitution Check

*Checked before research and again after the design: it passes.*

| Principle | Result |
|---|---|
| I. Controlled paths | Pass. An agent can do less than before; no new tool, key or setting. The text of the principle is narrowed first, in its own pull request (version 1.1.0), as the quality gates ask |
| II. Logs are untrusted | Pass. A ban's reason is free text: the id in it counts only if the executor's record confirms it. Only digits reach a command as ban ids |
| III. A test for every detection | No detection changes. Tests use RFC 5737 addresses and CrowdSec's recorded output |
| IV. Defensive and lab-only | Pass. No new attack scenario; the lab check touches `lab-01` only |
| V. The core stays pure | Pass. Reading the JSON and deciding are pure functions in Core; running commands stays in Server |
| VI. Documentation follows behaviour | Pass. Documents and changelog are part of the same pull request |

## Project Structure

### Documentation (this feature)

```text
specs/001-protect-person-bans/
├── spec.md
├── plan.md
├── research.md
├── data-model.md
├── quickstart.md
├── contracts/
│   ├── commands.md
│   └── agent-interfaces.md
├── checklists/requirements.md
└── tasks.md             # created by /speckit-tasks
```

### Source Code (repository root)

```text
src/IntrusionSentinel.Core/Actions/
├── ActiveBans.cs            # new: reads CrowdSec's JSON, owner of each ban, who decides an unblock
├── AgentActions.cs          # Check takes who owns the bans instead of a bool; ActionView knows the executor's awaiting-approval
└── ActionLedger.cs          # a finished unblock is closed
src/IntrusionSentinel.Server/
├── Actions/ActionsCommand.cs    # second check, removal by id, approve, reject, undo, off --undo-all, status
├── Actions/ActionService.cs     # first check, networks included; the option's reason
├── Tools/IntrusionTools.cs      # description of intrusion_act
├── A2a/A2aHandler.cs            # description of the act skill, text of cancel
└── wwwroot/index.html           # the reason next to "a person decides"
deploy/linux/
├── xrc-crowdsec             # verbs covering and lift
└── xrc-actions              # approve shows the whole entry; help
tests/IntrusionSentinel.Core.Tests/
├── ActiveBansTests.cs       # new
├── AgentActionTests.cs      # first check, executor, ledger, upgrade
└── Crowdsec/CrowdsecTests.cs    # the script's new verbs
tests/smoke/lab-bans.sh      # new: the lab check
Makefile                     # target lab-check-bans
```

**Structure Decision**: the existing projects. One new file in Core keeps the rule in one place, used by both checks.

## Order of work

1. **Core**: read the bans, find the owner, decide; the ledger and the view. Tests first.
2. **Root executor and scripts**: this closes the gap (user stories 1 and 3) and must be complete before step 3 is useful.
3. **Web service, MCP, REST, A2A, page**: the same answer everywhere (user story 4).
4. **Lab check**: `make lab-check-bans`, run on the lab.
5. **Documents**, last, so that they describe what was built and seen:
   - `README.md`: what an agent may do alone, and the ban check in the section about the lab;
   - the attack test's guides, `docs/lab.md` and `lab/README.md`: how to run `make lab-check-bans`, which attackers it uses,
     how to read the result;
   - `docs/reference.md`, `docs/connect-claude.md`, `RESPONSIBLE_USE.md`, `CLAUDE.md`, the constitution, `CHANGELOG.md`.
6. **Review** by `safety-reviewer`, then the pull request.

## Risks

| Risk | Answer |
|---|---|
| Another CrowdSec version answers with different JSON | Anything unexpected means "cannot be read": a person decides, and no ban is lost |
| CrowdSec is stopped: an agent can no longer correct its own ban alone | Accepted: the request waits, and a person sees why |
| New binary with an old `xrc-crowdsec`, during an upgrade | The unknown verb fails: the request waits |
| A person puts a ban between the check and the removal | Removal is by id: a ban not in the list is not touched |
| A person runs `xrc-crowdsec unblock` and lifts the network's ban without meaning to | Not changed here: it is a person's command. The help and the reference say it |

## Complexity Tracking

No violation to justify.
