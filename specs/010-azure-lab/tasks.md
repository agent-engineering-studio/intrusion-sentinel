# Tasks: The application on Azure, tested from the lab

**Input**: [spec.md](./spec.md), [plan.md](./plan.md), [research.md](./research.md), [data-model.md](./data-model.md),
[contracts](./contracts/), [quickstart.md](./quickstart.md)

T001 goes in a pull request of its own, before the rest: the constitution says that a principle is amended first, in
its own change. Until a person merges it, nothing here is used outside `lab-01`; the work against `lab-01` goes on
beside it. An agent runs every task against `lab-01`
only; T027 to T029 are a person's.

## Phase 1: The rules, first

- [x] T001 The amendment's text, for a person to read before it counts: principle IV in `.specify/memory/constitution.md` (version 1.2.0), the section "Testing a server outside the lab" of `RESPONSIBLE_USE.md`, the scope of `CLAUDE.md`, the table of `docs/ai-agents.md` (FR-005)

## Phase 2: Foundations, in the lab only

- [x] T002 The check sets `lab/attacker/checks/staging.json` and `production.json` as in [contracts/check-set.md](./contracts/check-set.md), and their loader with its refusals in `lab/attacker/checks.py`; tests in `lab/attacker/tests/test_checks.py` (FR-008, FR-009, FR-010). The two lists are empty until T007 and T008 confirm the names on the pinned versions: no name of a check is written from memory
- [x] T003 The sender with its limits in `lab/attacker/sender.py`: one place that counts and spaces every request of a trial, adds the mark, refuses any host but the armed one, stops on a person's stop, on the limit and on the errors of [research R6](./research.md); the limits of staging and of production are constants in the code; tests in `lab/attacker/tests/test_sender.py` (FR-010, FR-011, FR-012, SC-005)
- [x] T004 The forwarder for the two tools in `lab/attacker/forwarder.py`: a local proxy that sends through the sender of T003; tests in `lab/attacker/tests/test_forwarder.py` ([research R3](./research.md)). Written; its four tests open a local port, so they run only inside the attacker's container (`make lab-check-trials`) and pass there (24 tests in the image, without a network)
- [x] T005 The trial record in `lab/attacker/trials.py`, as in [contracts/trial-record.md](./contracts/trial-record.md), with `Trial.passed[].path` cut and cleaned as that contract says, written to a volume added in `lab/docker-compose.yml`; tests in `lab/attacker/tests/test_trials.py` (FR-004, FR-015)
- [x] T006 `make lab-check-trials` in `Makefile`: the console's tests, then the scenarios of this feature against `lab-01` (FR-019, SC-008). It runs the tests, then the five scenarios against `lab-01` (`lab/attacker/trial.py`)

## Phase 3: User Story 2 - the scanner and the web-firewall tester (P1), against `lab-01`

- [x] T007 [US2] Nuclei in `lab/attacker/Dockerfile` at a fixed version checked by hash, its templates copied at a fixed commit; confirm on that version the options named in [research R3](./research.md) and that it sends everything through the forwarder; write what was confirmed in `specs/010-azure-lab/research.md`
- [x] T008 [US2] GoTestWAF in `lab/attacker/Dockerfile`, the same way, with the same confirmation
- [x] T009 [US2] The scenario "scanner" in `lab/attacker/trial.py`: arguments built in code from the check set, results read as lines of JSON, carried as untrusted text; a check whose path the application does not have is counted as not applicable, not as stopped; marked as allowed outside the lab (FR-008, FR-013)
- [x] T010 [US2] The scenario "web-firewall tester" in `lab/attacker/trial.py`: the fixed families, the count by family of stopped and answered (FR-009, SC-003)
- [x] T011 [US2] Both scenarios in the console's page `lab/attacker/static/index.html`, in Italian and in English, with the stop button (FR-012)

## Phase 4: User Story 1 - a trial and its outcome (P1)

- [x] T012 [US1] Three hand-written scenarios in `lab/attacker/trial.py`: requests refused on several addresses, forms of SQL injection in the address (the product's own forms, harmless), SQL injection for the web firewall; each with its expected signal and its wait (FR-007, FR-014)
- [x] T013 [US1] Tests, then the permit's rules in `src/IntrusionSentinel.Core/Trials/TrialPermits.cs`: the fields and limits of [data-model.md](./data-model.md) `Target.Host`, `Target.Production`, `Target.Watch`, `Permit.Id`, `Permit.ObjectId`, `Permit.Name`, `Permit.Host`, `Permit.Production`, `Permit.Watch`, `Permit.IssuedAt`, `Permit.ExpiresAt`, `Permit.AuthorisationKeptAt`, `Permit.WindowFrom`, `Permit.WindowUntil`, `Permit.Revoked`, and when a permit holds; tests in `tests/IntrusionSentinel.Core.Tests/Trials/TrialPermitsTests.cs` (FR-002, FR-002a, FR-002c)
- [x] T014 [US1] The targets and the permits' file in `src/IntrusionSentinel.Server/Trials/TrialOptions.cs` and `TrialPermitStore.cs` (`Trials:Targets`, `trial-permits.json`, at most 50)
- [x] T015 [US1] The three routes of [contracts/permit.md](./contracts/permit.md) in `src/IntrusionSentinel.Server/Trials/TrialRoutes.cs`, on `IMachineRoles.IsAdministratorAsync` with `fresh: true`, refusing a sign-in that is not Entra, with `Permit.LastCheckAt` and `Permit.LastCheckFrom` of [data-model.md](./data-model.md); tests in `tests/IntrusionSentinel.Core.Tests/Trials/TrialRoutesTests.cs` (FR-002, FR-002a, FR-002b, FR-003, SC-009)
- [x] T016 [US1] The routes in the package's nginx (`deploy/linux/dashboard.sh`) and the button "permit for a trial" in the administrator's part of `src/IntrusionSentinel.Server/wwwroot/index.html`, in Italian and in English
- [x] T017 [US1] The console arms by permit in `lab/attacker/console.py`: the code checked with the watching server before arming and before every trial, the operator's name as the server gave it, a refusal when the server does not answer; the host also in the lab's `TRIAL_TARGETS`; outside the lab only the scenarios of this feature and the web ones of today, never a port scan, SSH, the VPN, a database port or Metasploit; tests in `lab/attacker/tests/test_arming.py` (FR-001 to FR-004, FR-006, SC-004)
- [x] T018 [US1] The comparison in `lab/attacker/compare.py`: reads `GET /api/cloud` of the permit's watch, and gives the outcome by the table of [data-model.md](./data-model.md); tests with stored answers in `lab/attacker/tests/test_compare.py` (FR-015, FR-016, SC-007)
- [x] T019 [US1] A test that the watch reads a request with the mark as any other, in `tests/IntrusionSentinel.Core.Tests/Cloud/CloudRulesTests.cs` (FR-017)

## Phase 5: User Story 3 - production (P2)

- [x] T020 [US3] The window and the shorter permit for a target marked as production, in `TrialPermits.cs` and its tests; the console refuses a trial outside the window and uses `production.json` (FR-002c, FR-010)
- [x] T021 [US3] The console says, before a trial on staging, when the target shares its watch with a production target; one trial at a time for an application (spec, edge cases)

## Phase 6: User Story 4 - the report (P2)

- [x] T022 [US4] The report in `lab/attacker/report.py` and in the console's page: what passed and was not seen first, and what changed since the set before for the same application; tests in `lab/attacker/tests/test_report.py` (FR-018, SC-006)

## Phase 7: The rest

- [x] T023 `docs/lab.md`, `docs/reference.md` (the settings `Trials:Targets`, the routes, the outcomes), `docs/azure.md`, `lab/README.md`, `CHANGELOG.md` (FR-005, principle VI)
- [x] T024 `lab/isolation-check.sh`: the forwarder and the two tools have no way out but the console's network, and only for an armed host (SC-004)
- [x] T025 `dotnet test IntrusionSentinel.slnx` with no warning, and `make lab-check-trials`
- [x] T026 The diff to `safety-reviewer`, and what it finds corrected. Corrected: a start names its target and carries
  the permit's code again; the console's trial routes answer only its own page (Host, Origin, JSON); the hosts of the
  trials have a list of their own (`TRIAL_TARGETS`) and are refused by the older arming; the guard of a running trial
  ends it when it fails; a trial is written when its sending ends and again when judged; the tools' user reaches only
  the forwarder's own address, proven at every start (not the console, not the resolver); the build refuses a template
  that tries a list, writes or is written by hand, and leaves out the tester's payloads that wait, change, run or name
  another machine; an address the server did not see is `not judged`; one live permit for an application, and an
  administrator withdraws them; with no state directory the permits stay in memory. Left for a person to decide: the
  exposure checks download the start of an exposed file if there is one (cut to 4 KB, never kept); the base images
  of the attacker are tags, not digests
- [ ] T027 A person merges the pull request of T001
- [ ] T028 A person, on staging, follows [quickstart.md](./quickstart.md): the first trials (SC-001, SC-002)
- [ ] T029 A person, on production, inside a declared window
- [ ] T030 Waits for specification 002 in the code: the report given to an agent through the toolkit (FR-018, second half)

## Order

T001 first. T002 to T006 before the stories. Phase 3 and T012 need only the lab. T013 to T016 need the server and can
go beside phase 3. T017 and T018 need both. Phases 5 and 6 after phase 4.

**First useful slice**: phases 1 to 3 and T012: every scenario and both tools, with their limits, proven against
`lab-01`.
