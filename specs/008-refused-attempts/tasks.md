# Tasks: Attempts that were refused, in the watch of Azure

**Input**: [spec.md](./spec.md), [plan.md](./plan.md)

- [x] T001 The thresholds, the known places and the rules switched off in `src/IntrusionSentinel.Core/Cloud/CloudPolicy.cs` and `src/IntrusionSentinel.Server/Cloud/AzureOptions.cs`, with the rules listed in `rulesOff` and a wrong name that stops the start (FR-002, FR-007, FR-009, FR-018)
- [x] T002 [US1] The question `sql-refused` in `src/IntrusionSentinel.Core/Cloud/CloudQueries.cs` and the rule `refused-sql-logins` in `src/IntrusionSentinel.Core/Cloud/CloudRules.cs` (FR-001 to FR-005)
- [x] T003 [US2] The question `exploring` and the rule `exploring-requests`, same files (FR-006 to FR-010)
- [x] T004 [US3] The question `injection`, the fixed forms and the rule `request-sql-injection`, same files (FR-011 to FR-014)
- [x] T005 The titles and the lines of the messages in `src/IntrusionSentinel.Core/Cloud/CloudAlerts.cs` (FR-015, FR-016, FR-019)
- [x] T006 Unit tests in `tests/IntrusionSentinel.Core.Tests/Cloud/CloudRulesTests.cs` and `CloudWatchTests.cs`: each rule, its levels and keys, the forms that match and the normal addresses that do not, the messages; the parser's check of the three questions in `KqlAnalysisTests.cs` (FR-020)
- [x] T007 Tests on the query engine in `tests/IntrusionSentinel.Core.Tests/Cloud/KqlEngineTests.cs`: one for each question, with what must not be found (FR-020, SC-001, SC-005)
- [x] T008 `azure check` reads the new questions: it asks every question of a source, nothing to add (FR-021)
- [x] T009 `docs/azure.md`, `docs/reference.md`, `CHANGELOG.md` (FR-022)
- [x] T010 Give the diff to `detection-reviewer` and `safety-reviewer` and correct what they find. From the safety review: a name written for an AI is left out by itself; a known city is still reported when something answered; three requests at least for an injection that obtained nothing; the sentences of `check` speak to a person; neutral names in the tests; the tool's description names the new rules; principle III recorded as partly met. From the detection review: the engine tests could not write a `real` cell; a city of normal users was reported as high; `entered` was lost after a stop; the place a person reads is the place a person can name; the forms of injection (misses and false positives); only a form that waits can be slow; a server error counts; the message names the address that got in and says when the place is a city
- [ ] T011 A person runs it on a real workspace: the columns of the audit for a refused login, and a week of signals (SC-002)
