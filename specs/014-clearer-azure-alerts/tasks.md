# Tasks: Fewer and clearer messages for a database login from a new origin

**Input**: [spec.md](./spec.md), [plan.md](./plan.md)

## Phase 1: Foundational

- [X] T001 Add `src/IntrusionSentinel.Core/Cloud/SqlOrigins.cs`: an approved origin (address or network), its limits,
  reading what a person wrote (also with dots in brackets), and whether an address is inside one
- [X] T002 Add `KnownSqlOrigins` to `src/IntrusionSentinel.Core/Cloud/CloudPolicy.cs`

## Phase 2: User Story 1 - One line for each account, and no line twice (P1)

- [X] T003 [US1] Tests in `tests/IntrusionSentinel.Core.Tests/Cloud/SqlOriginsTests.cs`: the two messages of the
  specification's "Why" become one line for each account; a few addresses and servers and the rest counted; the account
  with the most addresses first; names cleaned and never a link; every signal of a line recorded as said
- [X] T004 [US1] Test in the same file: no message of any rule has two lines alike, in 100 messages built from repeated
  signals
- [X] T005 [US1] In `src/IntrusionSentinel.Core/Cloud/CloudAlerts.cs` build one line for each account, and make one
  line of entries with the same text, with all their keys

## Phase 3: User Story 2 - An origin the organisation knows is not an alarm (P1)

- [X] T006 [US2] Tests in `SqlOriginsTests.cs`: same network is Low, `known: same-network`, not said and in the report;
  approved is not said, `firstUse` marked; with nothing approved a new network is High with the same key as before; a
  known login followed by an unknown one is said; the question asks for the network by account
- [X] T007 [US2] In `src/IntrusionSentinel.Core/Cloud/CloudQueries.cs` add the network and `sameNetwork` to the
  question, the unknown first; add the column to `tests/IntrusionSentinel.Core.Tests/Cloud/KqlAnalysisTests.cs`
- [X] T008 [US2] In `src/IntrusionSentinel.Core/Cloud/CloudRules.cs` give the signal `known`, `origin`, `firstUse` and
  its severity; in `CloudAlerts.cs` never say a signal with `known`
- [X] T009 [US2] In `src/IntrusionSentinel.Core/Cloud/CloudReport.cs` and
  `src/IntrusionSentinel.Server/Tools/CloudTools.cs` say what `known` means and list the approved origins
- [X] T010 [US2] A case for Microsoft's engine in `tests/IntrusionSentinel.Core.Tests/Cloud/KqlEngineTests.cs`: another
  address of the account's network is known, the same network for another account is not

## Phase 4: User Story 3 - The organisation's own origins are found, and a person approves them (P2)

- [X] T011 [US3] Tests in `SqlOriginsTests.cs`: what is an origin and what is refused, with the reason; the command
  adds, lists and removes and leaves the rest of the file; a refusal changes nothing; a setting that cannot be read
  stops the start; no tool an agent can call changes the list
- [X] T012 [US3] In `src/IntrusionSentinel.Server/Cloud/AzureOptions.cs`, `AzureEnvFile.cs`, `AzureSetupCommand.cs` and
  `AzureCommand.cs`: the setting, its lines in the file, and `azure origins list | add | remove`
- [X] T013 [US3] Not needed as planned: the setup has the list of addresses itself and asks the machine only for what
  is approved already (`azure origins list`), so no `azure origins propose` was added
- [X] T014 [US3] In `deploy/azure/setup.sh` read the outgoing addresses of the organisation's resources, show them in
  two groups with the resource each belongs to (the organisation's own public addresses; those Azure shares among
  customers), and give `azure origins add` only what a person said yes to; tests in
  `tests/IntrusionSentinel.Core.Tests/Cloud/AzureSetupScriptTests.cs`

## Phase 5: User Story 4 - The message says what to do with it (P3)

- [X] T015 [US4] Test and code: the message ends with what to check and the command that approves an origin, in the
  language of the alerts (`CloudAlerts.cs`, `SqlOriginsTests.cs`)

## Phase 6: Polish

- [X] T016 `docs/azure/connect.md`, `docs/reference.md`, `CHANGELOG.md`
- [X] T017 `dotnet test IntrusionSentinel.slnx`, warnings as errors
- [X] T018 Give the diff to the `detection-reviewer` and the `safety-reviewer` agents and correct what they find
- [ ] T019 See the workflow "Azure queries" pass on the pull request: it is the only place the question runs on
  Microsoft's engine

## State after the implementation (2026-12-31)

`dotnet test`: 1846 passed, 15 skipped (the engine's, as before), 0 failed.

T018, the detection reviewer: two ways the change could have muted a real attacker, both corrected and tested.

- A network became "known" the day after the first login from it, so an attacker's own first login, which is
  reported, made every address beside it silent. Now a network counts only when the account used it at least 7 days
  before the known period ends and on two days, and a login that was reported never turns quiet by itself.
- An IPv4 address written inside an IPv6 one would have put all such addresses in one network. It has no network now.

Also corrected: a message too long for the channel would have been refused and tried again for ever (lines and text
are now capped, the rest waits); logins from a known origin no longer push reported ones out of the state; an address
from a log is read as strictly as one a person approves; a line of the settings that is not an origin can be taken away.

T018, the safety reviewer: no way for data from Azure or from a log to become a command, no new power for an agent.
Corrected in the guided setup: a resource made in the last 30 days is marked NEW, as a new host is; the organisation's
own addresses are called its own "while the resource exists"; addresses are counted, not rows; an address the machine
would refuse is filtered before it is sent, and a refusal by the machine no longer stops the setup; a reading that
failed is said as such. The documents now say who can change the list: a person, as root on the machine or through
the guided setup.

Open:

- **T019**: the question has not run on Microsoft's engine yet.
- **The guided setup's question to Azure** (T014) was run only against a stand-in: the names of the properties where
  Azure writes outgoing addresses are from memory.
- **Leading zeros** in an address are refused by the code and have no test: the project's own guard refuses such a
  spelling in a command.

For the owner to decide:

- **Every key that reads the report sees the approved origins** (`knownSqlOrigins`), as the specification asks. For
  the addresses Azure shares among customers, that tells a key's holder where a login would not be announced.
- **An approved origin silences every account that logs in from it.** A first login by an administrator's account
  from the application's approved address is not a message; it is in the report with `firstUse`. That is what the
  specification asks (FR-013). The reviewer suggests a message of medium weight for it.
- **/64 for IPv6** is the usual size of one subnet, and in a cloud a public /64 may be shared. Not measured.
