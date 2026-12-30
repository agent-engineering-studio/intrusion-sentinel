# Tasks: The page is seen only after signing in

**Input**: [spec.md](./spec.md), [plan.md](./plan.md), [research.md](./research.md)

Tests come with every task that says "Tests, then". `[P]` marks a task that touches files no other open task touches.

## Phase 1: Foundational

- [x] T001 [P] Tests, then `Apr1` and `PageAccounts` in `src/IntrusionSentinel.Core/Page/`: the accounts file to accounts and back, the name's alphabet, the two kinds, PBKDF2 hashing and checking, the `$apr1$` check (plan.md, "Data model": PageAccount.Name, PageAccount.Kind, PageAccount.Hash); tests in `tests/IntrusionSentinel.Core.Tests/Page/PageAccountsTests.cs`
- [x] T002 [P] Tests, then `SignInThrottle` in `src/IntrusionSentinel.Core/Page/SignInThrottle.cs` (FR-018); tests in `tests/IntrusionSentinel.Core.Tests/Page/SignInThrottleTests.cs`
- [x] T003 [P] Tests, then `MachineRole` in `src/IntrusionSentinel.Core/Page/MachineRole.cs`: the request's address, and Azure's answer to "administrator or not" (FR-010); tests in `tests/IntrusionSentinel.Core.Tests/Page/MachineRoleTests.cs`
- [x] T004 `PageOptions` in `src/IntrusionSentinel.Server/Page/PageOptions.cs` with its checks (plan.md, "Data model": PageOptions.SignIn, PageOptions.SessionHours, PageOptions.Entra)

## Phase 2: User Stories 1 and 2 - Nothing before signing in; viewer and administrator (P1)

- [x] T005 [US1] `PageSignIn` in `src/IntrusionSentinel.Server/Page/PageSignIn.cs`: the session cookie, `/auth/me`, `/auth/login`, `/auth/logout`, and the gate on `/api`, `/brand` and `/logo` (FR-001 to FR-008); registered in `src/IntrusionSentinel.Server/Program.cs`; the public view decided by the gate in `src/IntrusionSentinel.Server/RestApi.cs`
- [x] T006 [US1] [US2] Tests in `tests/IntrusionSentinel.Core.Tests/Page/PageGateTests.cs`: every route with the page's key and no session is refused (SC-001); every route of the administrator's part is refused to a viewer (SC-002); a key of an agent works as before (FR-004); the session ends at sign-out and after its time
- [x] T007 [US2] `src/IntrusionSentinel.Server/wwwroot/index.html`: the sign-in first, the tabs by kind, the sign-out, a `401` brings the sign-in back

## Phase 3: User Story 4 - User name and password (P2)

- [x] T008 [US4] `PageAccountsFile` in `src/IntrusionSentinel.Server/Page/PageAccountsFile.cs` and `PageCommand` in `src/IntrusionSentinel.Server/Page/PageCommand.cs` (`page add|remove|password|list|adopt`); tests in `tests/IntrusionSentinel.Core.Tests/Page/PageCommandTests.cs` (FR-015, FR-016, FR-017)
- [x] T009 [US4] `deploy/linux/xrc-page`, and `deploy/linux/dashboard.sh`: the site without HTTP Basic, the account adopted once, the jail `sentinel-page`; the jail's name in `src/IntrusionSentinel.Core/Analysis/AttackCatalog.cs` with its test; `install.sh`, `package.sh`, `xrc-check`, the unit, `deploy/docker/`; tests in `tests/IntrusionSentinel.Core.Tests/DashboardScriptTests.cs`

## Phase 4: User Stories 3 and 5 - Microsoft Entra ID, and one command (P2, P3)

- [x] T010 [US3] `MachineRoles` in `src/IntrusionSentinel.Server/Page/MachineRoles.cs`: asks Azure with the machine's identity, keeps the answer, "viewer" when there is none (FR-011); tests in `tests/IntrusionSentinel.Core.Tests/Page/MachineRolesTests.cs`
- [x] T011 [US3] The OpenID Connect scheme in `src/IntrusionSentinel.Server/Page/PageSignIn.cs` (FR-009, FR-012, FR-013, FR-014); tests in `tests/IntrusionSentinel.Core.Tests/Page/EntraSignInTests.cs` with tokens signed by a key made in the test
- [x] T012 [US5] `page entra-check` in `PageCommand`, and `xrc-page entra` and `xrc-page password` in `deploy/linux/xrc-page` (FR-019)

## Phase 5: Polish

- [x] T013 [P] `docs/reference.md`, `docs/install.md`, `docs/azure.md`, `README.md`, `CHANGELOG.md` (FR-020, FR-021)
- [x] T014 `dotnet test IntrusionSentinel.slnx` with no warning; the diff to `safety-reviewer`, and what it finds corrected
- [ ] T015 A person turns the Entra sign-in on on a real machine and signs in as viewer and as administrator
