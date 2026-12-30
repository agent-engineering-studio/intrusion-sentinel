# Tasks: The list of abuse reports for an agent

**Input**: [spec.md](./spec.md), [plan.md](./plan.md)

- [x] T001 [US1] Tests, then `AbuseCandidates` in `src/IntrusionSentinel.Core/Actions/AbuseCandidates.cs`: who is a candidate, one candidate from a dossier and its package, the order, the cap and `leftOut`, the notice (FR-001 to FR-006, FR-014); tests in `tests/IntrusionSentinel.Core.Tests/AbuseCandidatesTests.cs`
- [x] T002 [US1] `ActionService.CandidatesAsync` in `src/IntrusionSentinel.Server/Actions/ActionService.cs`, with a test that the request writes nothing (FR-010, SC-003)
- [x] T003 [US1] The MCP tool `intrusion_abuse_reports` in `src/IntrusionSentinel.Server/Tools/IntrusionTools.cs`, read-only (FR-011, FR-012)
- [x] T004 [US1] `GET /api/abuse-reports` in `src/IntrusionSentinel.Server/RestApi.cs` (FR-016)
- [x] T005 [US2] The report of one address is the object the page reads (`ActionService.Package`): checked, nothing to add (FR-007). The help of `intrusion_abuse_report` says the two ways to send
- [x] T006 [US3] `docs/reference.md` (the tool, the section for whoever connects an agent) and `CHANGELOG.md` (FR-015)
- [x] T007 Give the diff to `safety-reviewer` and correct what it finds. Corrected: a caller that goes away no longer leaves "no abuse desk" in memory for hours; the candidate rule is the action's own (level, kinds of address, 7 days) and also holds for the report of one address; the period is at most 168 hours; one request at a time, reused for a minute, at most 40 dossiers; `complete` and the placeholders are in the list; the abuse desk must be one plain address; the three faces say the same about when to send. Left as they were, and said in the plan: an error of a reputation service is asked again at each request; the reverse name of each candidate is still asked
