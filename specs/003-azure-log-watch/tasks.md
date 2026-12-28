# Tasks: Azure log watch

**Input**: [spec.md](./spec.md), [plan.md](./plan.md), [contracts/mcp-tool.md](./contracts/mcp-tool.md)

## Core

- [x] T001 [US1] Tests, then `CloudQueries`: configuration values quoted, window by arrival time
- [x] T002 [US1] Tests, then `CloudTable`: columns by name, partial error, malformed answer
- [x] T003 [US1] Tests, then `CloudRules`: each rule, and its most likely false positive
- [x] T004 [US1] [US2] Tests, then `CloudState` and `CloudAlerts`: once in 24 hours, pace per rule, silent and unreadable sources, no link

## Server

- [x] T005 [US4] `AzureOptions` and its checks (FR-004, FR-009)
- [x] T006 [US1] Tests, then `LogAnalyticsClient`: one host, no redirect, no secret in an error
- [x] T007 [US1] [US2] Tests, then `CloudWatch`: look back after a stop, retry a failed message, one source's failure alone
- [x] T008 [US3] `CloudTools`, `GET /api/cloud`, registration only in the `azure` mode (FR-002, FR-012)
- [x] T009 [US4] `azure check`

## Delivery

- [x] T010 systemd unit for the second instance
- [x] T011 Guide `docs/azure.md`, README, website, reference, changelog, `docs/cloud-ai-attacks.md`
- [x] T012 `dotnet test` on everything
- [x] T013 Start the server in the `azure` mode and list its tools
- [x] T014 Review by `detection-reviewer`
- [ ] T015 Review by `safety-reviewer`
- [ ] T016 **A person**, on a real workspace: run `azure check`, then replace the test rows with real anonymised ones (SC-005)
