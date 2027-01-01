# Tasks: Lines from the attempts on Azure to the application, and cities in their place

**Input**: [spec.md](./spec.md), [plan.md](./plan.md). The tests of a story are written before its code.

## Phase 1: User Story 1 - A mark is where the log says (P1)

- [X] T001 [US1] Tests: `CloudCitiesTests.cs` (new), `CloudPlacesTests.cs`, `CloudRulesTests.cs`, `KqlTables.cs`,
  `KqlAnalysisTests.cs`, `KqlEngineTests.cs` in `tests/IntrusionSentinel.Core.Tests/Cloud/`: FR-001, FR-003, FR-006, AC-001, AC-004
- [X] T002 [US1] `CloudCities.cs`; the states in `CloudQueries.cs`, `CloudRules.cs`, `CloudState.cs`, `CloudPlaces.cs`
- [X] T003 [US1] `src/IntrusionSentinel.Server/Data/make-cities.py` and, from the files a person downloads, `cities.tsv`
  embedded in the server; `AzurePlacesReader.cs` uses it; a test on the real table (FR-002, SC-001)
- [X] T004 [US1] `wwwroot/index.html`: the position comes from the answer, the state is shown, GeoNames is credited
  (FR-004, FR-005); `NOTICE`

## Phase 2: User Story 2 - A line says what was tried (P2)

- [X] T005 [US2] Tests: `CloudRegionsTests.cs` (new), `CloudPlacesTests.cs`, the query tests: FR-007, FR-018, FR-019, AC-002, AC-003
- [X] T006 [US2] `CloudRegions.cs`; the components in the queries, the rules and the state; the regions in `CloudPlaces.cs`
- [X] T007 [US2] `AzureOptions.cs` (setting, validation) and `CloudWatch.cs` (given to the file)
- [X] T008 [US2] `wwwroot/index.html`: markers, lines, the switch, the note in two languages (FR-008 to FR-013)

## Phase 3: User Story 3 - The regions are set without writing a file (P3)

- [X] T009 [US3] Tests: `AzureRegionsCommandTests.cs` (new), `AzureSetupScriptTests.cs`: FR-014, FR-015, FR-020, AC-005
- [X] T010 [US3] `azure regions` in `AzureSetupCommand.cs`, `AzureEnvFile.cs`, `AzureCommand.cs`; `NO LINE` in the check
- [X] T011 [US3] `deploy/azure/setup.sh`: reads the location of the resources, shows the proposal, writes after a yes

## Phase 4: Polish

- [X] T012 `docs/azure/connect.md`, `docs/reference.md`, `CHANGELOG.md` (FR-016)
- [X] T013 The page opened in a browser with sample places: 200 places and lines, two watches (SC-002 to SC-005)
- [X] T014 The whole test suite, and the detection and safety reviews of the change, with their findings corrected
