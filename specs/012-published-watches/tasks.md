# Tasks: The watches of Azure, published with the MCP server

**Input**: [spec.md](./spec.md), [plan.md](./plan.md), [research.md](./research.md),
[contracts/install.md](./contracts/install.md), [quickstart.md](./quickstart.md). There is no data model: the feature
keeps no data of its own.

An agent writes the files and runs the tests. It never publishes on a real machine: T010 is a person's. Tests come
first in each story.

## Phase 1: User Story 1 - a published site leads to the watches too (P1)

**Independent test**: the script's tests, by anyone; the quickstart, by a person.

- [x] T001 [US1] Tests first, in `tests/IntrusionSentinel.Core.Tests/McpSiteScriptTests.cs`: `mcp_watches` on a folder of settings made for the test (the first watch, a named one, a file whose unit is not enabled, a bad name, a missing or doubled `Urls` line, the ports 8470, 8471, 8472 and one under 1024, two watches on one port); the site's text with two watches (two exact paths each, after the server's four and before `location / { deny all; }`, no key) and with none (the text of 011, unchanged) (FR-001, FR-002, FR-004 to FR-008)
- [x] T002 [US1] `deploy/linux/mcp-site.sh`: `mcp_watches` as in the contract, the site's text reads it (FR-001 to FR-008)

## Phase 2: User Story 2 - a person can see what is published (P2)

- [x] T003 [US2] Tests first, in the same file: the lines the publishing says for each watch; the block printed when another site holds port 443 has one block for each watch; the text of `xrc-check` names a published watch and a watch that is on and not in the site (FR-010 to FR-012)
- [x] T004 [US2] `deploy/linux/mcp-site.sh`: the lines said after publishing, and the printed block (FR-010, FR-012)
- [x] T005 [US2] `deploy/linux/xrc-check`: for each watch that is switched on, published at its path or not, with the command (FR-011)
- [x] T006 [US2] `deploy/linux/install.sh` (header and the text printed at the end) and `deploy/linux/install.env.example`: the watches follow `MCP_ALLOW` (FR-009, FR-014)
- [ ] T007 Give the diff of T002 to T006 to the `safety-reviewer` agent and correct what it finds

## Phase 3: User Story 3 - the guides say it (P3)

- [x] T008 [P] [US3] `docs/azure/connect.md` (step "Connect Claude" and "More than one workspace"), `docs/azure/architecture.md` (the table of what answers where), `docs/install.md` and `docs/reference.md` ("Where it answers"): the paths, how they are published, the block by hand only for a machine with a site of its own (FR-014)
- [x] T009 [US3] `CHANGELOG.md`, under Unreleased

## Phase 4: A person, on a real machine

- [ ] T010 The quickstart's second part on a machine with watches: the answers of its table, and a watch's path gone after the watch is switched off

## Requirements without a task of their own

- FR-003 (the same ranges): the watches' lines are inside the `server` block of 011, whose `allow` and `deny all` are
  not touched; T001 checks where the lines are.
- FR-013 (no tool, role or service changes): no task touches the server or a unit.

## Dependencies

- T001 before T002; T003 before T004 and T005; T007 after T006; Phase 3 after Phase 2; T010 after a release.

## MVP

User Story 1 alone: the site leads to the watches.
