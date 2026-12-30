# Tasks: The attempts on the application on Azure, on the map

**Input**: [spec.md](./spec.md), [plan.md](./plan.md)

- [x] T001 [US1] The position of an address in the three queries of the attempts, and kept by their rules, in `src/IntrusionSentinel.Core/Cloud/CloudQueries.cs` and `CloudRules.cs` (FR-005)
- [x] T002 [US1] Tests, then `CloudPlaces` in `src/IntrusionSentinel.Core/Cloud/CloudPlaces.cs`: the places of a signal, the file of a watch, the view of the page; tests in `tests/IntrusionSentinel.Core.Tests/Cloud/CloudPlacesTests.cs` (FR-001 to FR-004, SC-003)
- [x] T003 [US1] The watch writes `places.json` at each round, in `src/IntrusionSentinel.Server/Cloud/CloudWatch.cs` (FR-001, FR-014)
- [x] T004 [US1] `AzurePlacesReader` in `src/IntrusionSentinel.Server/Cloud/AzurePlacesReader.cs` and `GET /api/azure-places` in `src/IntrusionSentinel.Server/RestApi.cs` (FR-011, FR-013)
- [x] T005 [US1] The layer, its switch and its marks in `src/IntrusionSentinel.Server/wwwroot/index.html`, in Italian and in English (FR-006 to FR-008, FR-012)
- [x] T006 [US2] The list under the map, same file (FR-009)
- [x] T007 [US3] The notices of a watch that does not answer and of a source that is not watched, same file (FR-010, SC-004)
- [x] T008 The route in the package's nginx (`deploy/linux/dashboard.sh`) and the line of `deploy/linux/xrc-check` (FR-013, FR-015)
- [x] T009 `docs/azure.md`, `docs/reference.md`, `CHANGELOG.md` (FR-016)
- [x] T010 Give the diff to `safety-reviewer` and correct what it finds. Corrected: a failed refresh left old marks; the public view said the watches' names, the sources not watched and internal addresses; the file read without a limit and at every request; a watch dropped in silence; a city placed by name alone; documentation addresses in one test; three comments
- [ ] T011 A person opens the page on a machine with a watch and real places (SC-001, SC-002, SC-005)
