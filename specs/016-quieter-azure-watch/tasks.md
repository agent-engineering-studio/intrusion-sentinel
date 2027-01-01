# Tasks: A quieter watch of Azure that says what is missing

**Input**: [spec.md](./spec.md), [plan.md](./plan.md)

## Phase 1: User Story 1 - The first days of a database's logs (P1)

- [X] T001 [US1] Tests in `tests/IntrusionSentinel.Core.Tests/Cloud/SqlLearningTests.cs`: a login on a learning server
  is kept, marked and not said alone; one summary a day with its counts and the named accounts; refused logins are
  said at once; the eighth day; a server with old logs is not learning; a gap in the logs does not start it again
- [X] T002 [US1] In `src/IntrusionSentinel.Core/Cloud/CloudQueries.cs` return each server's oldest audit record with
  the new logins; `KqlAnalysisTests.cs` and `KqlEngineTests.cs`
- [X] T003 [US1] In `src/IntrusionSentinel.Core/Cloud/CloudRules.cs`, `CloudState.cs` and `CloudAlerts.cs`: the first
  record of each server, the learning mark, the summary, what goes first when signals are too many
- [X] T004 [US1] In `src/IntrusionSentinel.Core/Cloud/CloudReport.cs` and `CloudWatches.cs`: the note and the check's
  words for a learning signal

## Phase 2: User Story 2 - The setup knows every name of your own resources (P1)

- [X] T005 [US2] Tests in `tests/IntrusionSentinel.Core.Tests/Cloud/HostProposalTests.cs`: a regional name, the graph
  interface and an AI account's endpoints are "yours"; a name that differs by one character is not placed; the shared
  telemetry host is the platform's
- [X] T006 [US2] In `src/IntrusionSentinel.Core/Cloud/HostProposal.cs` the shared endings and the graph ending; in
  `deploy/azure/setup.sh` the five questions to Resource Graph; `AzureSetupScriptTests.cs`

## Phase 3: User Story 4 - A source that is not expected here (P2)

- [X] T007 [US4] Tests in `CloudGapsTests.cs`: `azure sources off|on|list`; the last
  source is refused; the report lists the sources that are off; a watch is healthy without them; the check says when
  their logs are there
- [X] T008 [US4] `azure sources` in `src/IntrusionSentinel.Server/Cloud/AzureSetupCommand.cs` and `AzureEnvFile.cs`;
  `sourcesOff` in `CloudReport.cs`, `CloudWatch.cs`, `CloudWatches.cs`; `SKIPPED` and `PRESENT` in `AzureCommand.cs`
- [X] T009 [US4] In `deploy/azure/setup.sh` ask whether a missing source is expected; in `deploy/linux/xrc-check`
  name the sources that are off in the watch's line

## Phase 4: User Story 3 - A request ready for whoever runs the subscription (P2)

- [X] T010 [US3] Tests in `tests/IntrusionSentinel.Core.Tests/Cloud/CloudGapsTests.cs`: a refusal asks for the role
  and nothing else; a missing table asks for the setting and says that no role is missing; the same gap of several
  watches is written once; nothing missing is one line; no secret in the text
- [X] T011 [US3] Add `src/IntrusionSentinel.Core/Cloud/CloudGaps.cs`; `azure request` and `REFUSED` in
  `src/IntrusionSentinel.Server/Cloud/AzureCommand.cs`
- [X] T012 [US3] In `deploy/linux/xrc-check`: one fault of a watch once, `--request`; script tests

## Phase 5: Polish

- [X] T013 `docs/azure/connect.md`, `docs/reference.md`, `CHANGELOG.md`
- [X] T014 The whole test suite (1916 passed, 15 skipped here: the engine tests run in CI); the detection and the
  safety review of the change, and their findings corrected: every server remembered at each reading; a login of the
  learning days that comes again is said; addresses and a length in the summary; the setup goes on at a refused
  workspace; the request's question names a column of the audit; sources not read are never taken from a file
- [ ] T015 Not done here: a run on a real machine and a real workspace (a person does it)
