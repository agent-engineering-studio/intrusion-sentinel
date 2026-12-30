# Tasks: Azure-only mode

**Input**: [spec.md](./spec.md), [plan.md](./plan.md), [research.md](./research.md), [contracts/settings.md](./contracts/settings.md)

Tests come first in every task that says "Tests, then": the constitution asks for a test with each mapping. `[P]` marks a
task that touches files no other open task touches.

## Phase 1: Setup

- [x] T001 Read the callers of `IAlertSender`, `AlertOptions.Enabled`, `InvestigationService`, `HttpSiteLocation`, `GeoDatabaseLoader` and `ActionWatcher` in `src/IntrusionSentinel.Server/`, and list in `specs/004-azure-only-mode/plan.md` (section "Callers") every place that makes an outgoing call, the agent's tunnel and the collector's storage included, and whether its host is Microsoft's

## Phase 2: Foundational (blocks every story)

- [x] T002 Tests, then `OutsidePolicy` in `src/IntrusionSentinel.Core/Perimeter/OutsidePolicy.cs`: the list of outside services, which are refused in the mode, and whether a host is Microsoft's (exact names and endings, `https` only, the metadata address); tests in `tests/IntrusionSentinel.Core.Tests/Perimeter/OutsidePolicyTests.cs`
- [x] T003 `PerimeterOptions` in `src/IntrusionSentinel.Server/Perimeter/PerimeterOptions.cs` (`plan.md`, section "Data model": PerimeterOptions.AzureOnly, PerimeterOptions.WorkspaceId, PerimeterOptions.ManagedIdentityClientId), registered in `src/IntrusionSentinel.Server/Program.cs` for every mode

## Phase 3: User Story 1 - The alerts arrive in Teams (P1)

**Goal**: an alert reaches a Teams channel. **Independent test**: a fake HTTP handler receives one card for one alert.

- [x] T004 [P] [US1] Tests, then `TeamsMessage` in `src/IntrusionSentinel.Core/Perimeter/TeamsMessage.cs`: text to a card of text runs (one block a line, no Markdown, no link, no mention), the length cut that keeps the first lines, and the check of a workflow address (FR-003, FR-008); tests in `tests/IntrusionSentinel.Core.Tests/Perimeter/TeamsMessageTests.cs`
- [x] T005 [US1] `AlertOptions.Teams.WorkflowUrl` and `Enabled` as "a channel is set" in `src/IntrusionSentinel.Server/Alerts/AlertOptions.cs`, with the names of the channels that are on (FR-006)
- [x] T006 [US1] Tests, then `TeamsAlertSender` in `src/IntrusionSentinel.Server/Alerts/TeamsAlertSender.cs`: posts the card, follows no redirect, scrubs the address from every error (FR-002, SC-007); tests in `tests/IntrusionSentinel.Core.Tests/Alerts/TeamsAlertSenderTests.cs`
- [x] T007 [US1] Tests, then `AlertChannels` in `src/IntrusionSentinel.Server/Alerts/AlertChannels.cs`: sends to every channel that is on, one failure does not stop the other, sent when at least one took it (FR-007); tests in `tests/IntrusionSentinel.Core.Tests/Alerts/AlertChannelsTests.cs`
- [x] T008 [US1] Register the channels in `src/IntrusionSentinel.Server/Program.cs` (`AddTelegramAlerts` becomes `AddAlerts`): the Application Insights warning for Teams too, the start-up line `alerts: on (…)` or `OFF`, the same line in `src/IntrusionSentinel.Server/Cloud/CloudWatch.cs`
- [x] T009 [US1] `src/IntrusionSentinel.Server/Alerts/AlertsCommand.cs`: the test message goes to each channel and says each outcome (FR-005)
- [x] T010 [US1] `deploy/linux/xrc-alerts`: `teams`, `off teams`, and `status` and `from-env` for Teams (`TEAMS_WORKFLOW_URL`); the address is read hidden and never echoed; tests of the script next to the existing ones

**Checkpoint**: Teams works with the mode off. This is the first thing that can be delivered alone.

## Phase 4: User Story 2 - One setting, and nothing goes outside (P1)

**Goal**: with the mode on, no call leaves Microsoft's services. **Independent test**: every outside client, with keys set, makes zero requests.

- [x] T011 [US2] Tests, then `PerimeterHandler` in `src/IntrusionSentinel.Server/Perimeter/PerimeterHandler.cs`: refuses a host that is not Microsoft's when the mode is on, lets everything through when it is off (FR-010, FR-014); put on every outgoing `HttpClient` created in `src/IntrusionSentinel.Server/` (`InvestigationService.CreateClient`, the alert senders, the site location, the agent); tests in `tests/IntrusionSentinel.Core.Tests/Perimeter/PerimeterHandlerTests.cs`
- [x] T012 [US2] Alerts in the mode: Telegram is ignored even with a token, and the alerts are `OFF` without Teams (FR-011, edge case 1), in `src/IntrusionSentinel.Server/Program.cs` and `src/IntrusionSentinel.Server/Alerts/AlertOptions.cs`; tests in `tests/IntrusionSentinel.Core.Tests/Alerts/`
- [x] T013 [US2] Dossier in the mode: no RDAP, no reputation service, with the notes of the contract, in `src/IntrusionSentinel.Server/Investigation/InvestigationService.cs`; tests in `tests/IntrusionSentinel.Core.Tests/InvestigationTests.cs`
- [x] T014 [US2] Actions in the mode: `report-abuseipdb` is refused with the reason of the contract, and `ActionWatcher` sends nothing to the abuse database (FR-013), in `src/IntrusionSentinel.Server/Actions/`; tests in `tests/IntrusionSentinel.Core.Tests/AgentActionTests.cs`
- [x] T015 [US2] The start-up line `azure-only: on. Refused: …` with each ignored key named and never its value, `azureOnly` and `alertChannels` in `/api/health`, and the line in `azure check` (FR-012), in `src/IntrusionSentinel.Server/Program.cs` and `src/IntrusionSentinel.Server/Cloud/AzureCommand.cs`
- [x] T016 [US2] `deploy/linux/xrc-perimeter` (`on`, `off`, `status`), `EnvironmentFile=-/etc/intrusion-sentinel/perimeter.env` in the three units in `deploy/linux/`, the script and its file in `deploy/linux/install.sh` and `deploy/package.sh`; `deploy/linux/xrc-geo` downloads nothing in the mode and says why

**Checkpoint**: the promise holds. The map has no places and the dossier no owner from outside, and both say why.

## Phase 5: User Story 3 - The map without an outside service (P2)

**Goal**: places from the workspace, the server's marker from its region. **Independent test**: a stored answer of the workspace gives a place.

- [x] T017 [P] [US3] Tests, then `PlaceQuery` in `src/IntrusionSentinel.Core/Perimeter/PlaceQuery.cs`: the query for a batch (only parsed addresses, never private, reserved or documentation ones: FR-018), the answer to `GeoLocation`, the country's code from its name; tests in `tests/IntrusionSentinel.Core.Tests/Perimeter/PlaceQueryTests.cs`, and the query in the KQL parser test of `tests/IntrusionSentinel.Core.Tests/Cloud/`
- [x] T018 [P] [US3] Tests, then `AzureRegions` in `src/IntrusionSentinel.Core/Perimeter/AzureRegions.cs`: region name to coordinates, unknown region to nothing; tests in `tests/IntrusionSentinel.Core.Tests/Perimeter/AzureRegionsTests.cs`
- [x] T019 [US3] Tests, then `WorkspacePlaces` in `src/IntrusionSentinel.Server/Perimeter/WorkspacePlaces.cs`: answers from memory, asks in the background in batches, keeps an answer 24 hours, takes the network's owner from the file when it is there and names both sources (FR-015, FR-017, FR-019); tests in `tests/IntrusionSentinel.Core.Tests/Perimeter/WorkspacePlacesTests.cs`
- [x] T020 [US3] Tests, then `MetadataSiteLocation` in `src/IntrusionSentinel.Server/Perimeter/MetadataSiteLocation.cs` (FR-016); tests in `tests/IntrusionSentinel.Core.Tests/Perimeter/MetadataSiteLocationTests.cs`
- [x] T021 [US3] Register both in `src/IntrusionSentinel.Server/Program.cs` when the mode is on; without a workspace the places are off and the start-up log says why

## Phase 6: User Story 4 - The dossier from Microsoft's own intelligence (P3)

**Goal**: registration and reputation from Microsoft Graph. **Independent test**: a stored answer gives both; a refusal gives the note.

- [x] T022 [P] [US4] Tests, then `MicrosoftIntelligence` in `src/IntrusionSentinel.Core/Perimeter/MicrosoftIntelligence.cs`: Graph's reputation and whois to `ReputationEntry` and `RegistryInfo`, every text cleaned and marked untrusted (FR-022), with Microsoft's documented examples; tests in `tests/IntrusionSentinel.Core.Tests/Perimeter/MicrosoftIntelligenceTests.cs`
- [x] T023 [US4] Tests, then `GraphIntelligence` in `src/IntrusionSentinel.Server/Perimeter/GraphIntelligence.cs`: the two calls with the identity's token, "refused" and "not found" told apart, no redirect; used by `src/IntrusionSentinel.Server/Investigation/InvestigationService.cs` only in the mode (FR-020, FR-021); tests in `tests/IntrusionSentinel.Core.Tests/Perimeter/GraphIntelligenceTests.cs`

## Phase 7: Polish

- [x] T024 [P] `docs/reference.md`: the settings, the two commands, the table "what leaves the machine" with the mode off and on (FR-024)
- [x] T025 [P] `docs/azure.md` and `docs/azure-vm.md`: Teams step by step, the mode, the Graph permission and its commands, what a customer loses (FR-023, FR-025); `README.md` and `.github/pages/` where they name Telegram as the only channel
- [x] T026 `CHANGELOG.md` under `[Unreleased]`; `private/templates/vm-runbook.md` for the two commands
- [x] T027 `dotnet test IntrusionSentinel.slnx` with no warning; give the diff to `safety-reviewer`, and correct what it finds

## Dependencies

- T002 and T003 before everything else.
- User Story 1 needs nothing from the others. User Story 2 needs T005 to T008 for its alert part (T012).
- User Stories 3 and 4 need User Story 2: they exist only in the mode.
- T004, T017, T018 and T022 are pure and can be written at the same time.

## Strategy

Deliver in the order of the phases. After Phase 3 the Teams channel is usable by anyone. After Phase 4 the promise to the
customer is true, with a poorer map and dossier. Phases 5 and 6 give them back from Microsoft's services.
