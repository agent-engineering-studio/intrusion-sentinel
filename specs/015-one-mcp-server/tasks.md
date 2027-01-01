# Tasks: One MCP server for everything an installation watches

**Input**: [spec.md](./spec.md), [plan.md](./plan.md)

## Phase 1: Foundational

- [X] T001 Add `src/IntrusionSentinel.Core/Cloud/CloudWatches.cs`: what a watch writes (`CloudReportFile`), the single
  answer, the four states, the coverage
- [X] T002 In `src/IntrusionSentinel.Server/Cloud/CloudWatch.cs` write `report.json` at every reading, and give a
  signal its `SeenAt` in `src/IntrusionSentinel.Core/Cloud/CloudReport.cs`
- [X] T003 Add `src/IntrusionSentinel.Server/Cloud/CloudReportsReader.cs`: finds the watches and reads their files

## Phase 2: User Story 1 - One server answers for every watch (P1)

- [X] T004 [US1] Tests in `tests/IntrusionSentinel.Core.Tests/Cloud/CloudWatchesTests.cs`: every watch named with its
  cloud and signals; one watch by its id; a name that is none; no watch at all; the marks of untrusted text
- [X] T005 [US1] `intrusion_cloud_alerts` in `src/IntrusionSentinel.Server/Tools/IntrusionTools.cs`, `/api/cloud` in
  `src/IntrusionSentinel.Server/RestApi.cs`, the reader in `src/IntrusionSentinel.Server/Program.cs`
- [X] T006 [US1] Tests with the real server in `tests/IntrusionSentinel.Core.Tests/Cloud/AzureModeTests.cs`: the tool
  answers with the machine's key, is read-only, and nothing is answered without a key; a round of a watch writes its
  report with no key in it (`CloudWatchTests.cs`)

## Phase 3: User Story 2 - The server says what this installation watches (P1)

- [X] T007 [US2] Test and code: `intrusion_coverage`, the machine's guardians and each watch with its cloud; a cloud
  that is not watched is never named as if it were

## Phase 4: User Story 3 - A watch that is not working is said (P1)

- [X] T008 [US3] Tests: stopped, never started, a file that is not a report, a link, a file too long, one from the
  future; a watch whose sources are not all read; one removed long ago; the size of the answer

## Phase 5: User Stories 4 and 5 - Who reads, and the paths of each watch (P2, P3)

- [X] T009 [US5] In `deploy/linux/mcp-site.sh` write no path of a watch and take away those an earlier version wrote;
  in `deploy/linux/install.sh` do it at every run; tests in `tests/IntrusionSentinel.Core.Tests/McpSiteScriptTests.cs`
- [X] T010 [US5] In `deploy/linux/xrc-check` say the one server, a watch that runs and wrote nothing lately, and a
  path that is still in the site

## Phase 6: User Story 6 and polish

- [X] T011 [US6] `docs/azure/connect.md`, `docs/azure/architecture.md`, `docs/reference.md`, `CHANGELOG.md`
- [X] T012 `dotnet test IntrusionSentinel.slnx`: 1861 passed, 15 skipped as before, 0 failed
- [X] T013 Give the diff to the `safety-reviewer` agent and correct what it finds
- [ ] T014 On a real machine: install, see the paths go, ask the one server for every watch

## What the safety review changed

No way was found to reach the tools without a key, and nothing lets an agent change a watch. Corrected and tested:

- **A watch that never started was not named.** The machine's service may not open the folder of the watches'
  settings. The install and `azure init` now list the watches that are set up, by name only, in the install's own
  folder, and the server reads that list. With no list (an earlier version) the answer says that the watches could not
  all be listed, and is not healthy.
- **A watch that is still set up is never forgotten**, however long it has been silent. Only one that is no longer in
  the list is dropped after 30 days. A file with no time is not a report.
- **A file is believed only as far as a watch could have written it**: rule names, severities, sources and states
  from the toolkit's lists, a cloud this version watches, an interval a watch may have. What a person should check is
  written again from the rule, the nested note is dropped, the approved origins are read as addresses. One bad file
  makes its watch unreadable and never stops the others.
- **Never healthy** when the watch asked for does not exist, or when the list is not complete. The coverage says the
  same.
- **No watch can be called `default`**, the id of the first one.
- **The install says what changed**, once, in a block that begins with `CHANGED:`: what a key now reads, what stops
  answering, and what a person removes by hand from a site of their own.
- **Taking the old paths away** checks every step and puts the site back if one fails. Where nothing is started, the
  install says that nginx still serves them until its next reload.
- **`xrc-check`**: a watch that has just started is a note, not a fault; three hours without a report is a fault.

## For the owner to know

- An administrator of the monitoring page reads the watches too, through the page's own key. A viewer does not.
- A server that holds keys of more than one tenant gives every watch to each of them: the answer about the watches
  has no tenant. On a machine with one organisation's keys this changes nothing.

## Open

- **T014**: no real machine has run this yet.
