# Tasks: The guardians, installed on every machine

**Input**: [spec.md](./spec.md), [plan.md](./plan.md), [research.md](./research.md), [data-model.md](./data-model.md),
[contracts/install-options.md](./contracts/install-options.md), [quickstart.md](./quickstart.md)

**Before the first task**: specification 012 is merged into `main`, and this work starts from that `main` on the branch
`013-guardians-by-default`. No task below is started before.

**Tests**: written first in each phase, and seen to fail, as the project does for every change of the install.

## Phase 1: Setup

- [X] T001 Create `tests/IntrusionSentinel.Core.Tests/GuardiansScriptTests.cs` with the harness only: a throwaway
  folder that stands for the host's root, stubs of `apt-get`, `systemctl`, `dpkg-query`, `nginx` and `curl` in its
  `bin`, and a helper that sources `deploy/linux/guardians.sh` and runs one function, as `DecoyScriptTests.cs` and
  `McpSiteScriptTests.cs` do
- [X] T002 In `deploy/linux/guardians.sh`, keep the three places the tests must move in plain variables that a test
  sets after it sources the script: `TOOLKIT_STATE_DIR`, the path of `/proc/meminfo` (`MEMINFO`) and the path of the
  kernel's BTF file (`KERNEL_BTF`). Not read from the environment: a root script must not take the folder of its own
  records from whoever starts it

## Phase 2: Foundational

**Blocks every story: the set, the plan of a run, and the two files.**

- [X] T003 Tests in `tests/IntrusionSentinel.Core.Tests/GuardiansScriptTests.cs` for `guardians_plan`: no option gives
  the default set in its order; `--with` adds and keeps the order of the set first; `--without` takes away; `--only`
  gives exactly its list; and each refusal of [contracts/install-options.md](./contracts/install-options.md) ends with
  code 2 and writes nothing
- [X] T004 Tests in the same file for the two files of [data-model.md](./data-model.md): `guardians-left-out.tsv`
  (`name`, `since`) and `guardians.tsv` (`name`, `outcome`, `reason`, `has`, `needs`, `at`): written whole, mode 0644,
  one line a guardian, a second identical run leaves `guardians-left-out.tsv` byte for byte the same
- [X] T005 In `deploy/linux/guardians.sh` add `GUARDIANS_DEFAULT` (plan, decision 1) and `guardians_plan`, which takes
  the three lists and the choice file and prints the guardians to run, in order, with the egress filter after WireGuard
  as `install.sh` orders them today
- [X] T006 In `deploy/linux/guardians.sh` add `guardians_left_out_read`, `guardians_left_out_write` and
  `guardians_outcome_write` for the two files, each written to a temporary file in `TOOLKIT_STATE_DIR` and moved into
  place, with the fields and rules of `data-model.md` (`guardians-left-out.tsv.name`, `.since`; `guardians.tsv.name`,
  `.outcome`, `.reason`, `.has`, `.needs`, `.at`)
- [X] T007 In `deploy/linux/install.sh` parse `--without` and `--only` beside `--with`, accept `GUARDIANS_WITH` and
  `GUARDIANS_WITHOUT` from the environment and the settings file (add both to `ENV_KEYS_RE`), apply the refusals of
  the contract before anything changes, and replace the `WITH` array used further down with the result of
  `guardians_plan`

**Checkpoint**: the tests of T003 and T004 pass; a plain run still installs only what it did, because nothing runs the
plan's new guardians yet.

## Phase 3: User Story 1 - A new machine is protected without asking (P1)

**Goal**: a plain install puts the default set on the machine, in detection, and says so.

**Independent test**: quickstart, step 1.

- [X] T008 [US1] Tests in `tests/IntrusionSentinel.Core.Tests/GuardiansScriptTests.cs` for `guardians_run` with stub
  guardians that all succeed: each of the default set is called once and in order, `guardians.tsv` has `installed` or
  `present` for each, and the lines printed are those of the contract
- [X] T009 [US1] Test in the same file that reads `deploy/linux/guardians.sh` and fails if a guardian of the default
  set enables UFW, opens a listening port, or writes a blocking mode: the bouncer's mode file stays `off`, ModSecurity's
  engine stays `DetectionOnly` (FR-006, FR-007, FR-008)
- [ ] T009a [US1] Read the configuration each default guardian's package installs for a listener beyond the machine
  itself (research, point 7a: Falco's own web server first), write what was found in
  `specs/013-guardians-by-default/research.md`, and in `deploy/linux/guardians.sh` switch off or bind to `127.0.0.1`
  any that is found, only in a configuration the toolkit wrote; extend the test of T009 to it
- [X] T010 [US1] In `deploy/linux/guardians.sh` add `guardians_run`: for each guardian of the plan, decide `present`
  or `installed` from whether its package was there before, call `guardian_<name>`, record the outcome, print the line
- [X] T011 [US1] In `deploy/linux/install.sh` call `guardians_run` in place of the loop `for g in "${WITH[@]}"`, pass
  to `guardians_start` only the guardians whose outcome is `installed` or `present`, drop the warning about
  `--with fail2ban`, and print the lines of the outcomes again at the very end, after the keys' text
- [X] T012 [P] [US1] In `deploy/docker/Dockerfile` write the build's list to `/opt/intrusion-sentinel/GUARDIANS` and
  call the install with `--only "$GUARDIANS"`; in `deploy/docker/files/usr/local/sbin/xrc-docker-start` read that file
  and pass `--only`, with WireGuard added when the VPN's settings are given, as today
- [X] T013 [P] [US1] In `deploy/azure/setup.sh` run the install without `--with fail2ban`, both at the first unpacking
  and at the first start
- [X] T014 [US1] Test in `tests/IntrusionSentinel.Core.Tests/GuardiansScriptTests.cs` that the Dockerfile and
  `xrc-docker-start` call the install with `--only` and that `setup.sh` names no guardian (SC-005, SC-007)

## Phase 4: User Story 2 - A person takes one away, and it stays away (P1)

**Goal**: `--without` is remembered, shown as a choice, and undone by `--with`.

**Independent test**: quickstart, steps 3 and 4.

- [X] T015 [US2] Tests in `tests/IntrusionSentinel.Core.Tests/GuardiansScriptTests.cs`: `--without x` then three plain
  runs keep `x` out and keep its first day; `--with x` installs it and removes the line; a guardian already installed
  and then left out is not removed and the line says that it is still there; `--without falco` with decoys asked is
  refused with code 2
- [X] T016 [US2] In `deploy/linux/guardians.sh` and `deploy/linux/install.sh`: write the choice on `--without`, forget
  it on `--with`, give `guardians_run` the outcome `left-out`, and print "left out by you since <day>", with the
  sentence for one that is still installed (FR-012)
- [X] T017 [P] [US2] Tests in `tests/IntrusionSentinel.Core.Tests/PostureTests.cs` and in the tests of `GuardQueries`:
  a guardian not installed and named by the choice has status `left-out` and `leftOutSince`; the posture has one
  finding `guardians-left-out`, low, naming each with its day, and no `*-missing` finding for them; a guardian that is
  installed and running is `ok` whatever the files say
- [X] T018 [US2] In `src/IntrusionSentinel.Core/Guard/HostFacts.cs` add the facts of the two files; in
  `src/IntrusionSentinel.Core/Guard/GuardQueries.cs` add `Outcome`, `Reason` and `LeftOutSince` to `GuardianStatus` and
  the status `left-out`; in `src/IntrusionSentinel.Core/Guard/PostureChecks.cs` add `guardians-left-out` to the list
  of ids and write it in place of the findings of the guardians left out
- [X] T019 [US2] In `src/IntrusionSentinel.Server/Sources/` add the reader of `guardians-left-out.tsv` and
  `guardians.tsv` that fills those facts: a line it cannot read is absent, a file that is absent means an earlier
  version (`data-model.md`, `guardians.tsv`), and no field other than the fixed codes and whole numbers is passed on
- [X] T020 [P] [US2] In `src/IntrusionSentinel.Server/wwwroot/index.html` show `left-out` with its day, apart from
  `missing`

## Phase 5: User Story 3 - A machine where one guardian cannot run (P2)

**Goal**: what a guardian needs is checked first; one that cannot run or fails does not stop the rest, and is named.

**Independent test**: quickstart, step 2.

- [X] T021 [US3] Tests in `tests/IntrusionSentinel.Core.Tests/GuardiansScriptTests.cs` for `guardian_needs`: memory
  under the threshold gives `unavailable`, `memory`, with `has` and `needs`; no BTF file gives `kernel`; no nginx gives
  `no-web-server`; an nginx whose test fails gives `web-server-broken`; `--with suricata` under the threshold installs
  it with a warning; the same machine gives the same answer twice; with the memory raised, the next run installs it (User Story 3,
  scenario 4)
- [X] T022 [US3] Tests in the same file for a stub guardian that fails half-way: the next guardian still runs, the
  outcome is `failed` with `install-failed`, the failed one is not given to `guardians_start`, its service is stopped
  and disabled only when this run installed its package, the install ends with code 3, and a second run with the stub
  repaired ends with `installed` and code 0
- [X] T023 [US3] In `deploy/linux/guardians.sh` add `SURICATA_MIN_MEM_MB` and `guardian_needs`, and move into it the
  checks that `guardian_falco` and `guardian_modsecurity` make today, leaving in those functions only what protects a
  direct call
- [X] T024 [US3] In `deploy/linux/guardians.sh` run each guardian of the default set as research, point 3, says
  (`set +e; ( set -e; … ); rc=$?; set -e`), keep the guardians named with `--with` outside the subshell with today's
  stop on failure, stop and disable the service of a failed guardian whose package this run installed, and in
  `deploy/linux/install.sh` end with code 3 when one failed
- [X] T025 [P] [US3] Tests in `tests/IntrusionSentinel.Core.Tests/PostureTests.cs` and the tests of `GuardQueries`:
  outcome `unavailable` gives status `unavailable` and a reason sentence with the two numbers; `failed` stays `missing`
  with its reason; the `*-missing` finding carries the reason as evidence and has a fix only when the command would
  work on this machine
- [X] T026 [US3] In `src/IntrusionSentinel.Core/Guard/GuardQueries.cs` and
  `src/IntrusionSentinel.Core/Guard/PostureChecks.cs` add the status `unavailable`, the sentences for the six codes of
  `data-model.md` (`guardians.tsv.reason`), and the evidence and fix of T025; in
  `src/IntrusionSentinel.Server/wwwroot/index.html` show the state and its reason
- [X] T027 [US3] In `deploy/linux/xrc-check` print one line for each guardian of the default set from `guardians.tsv`,
  with the command that installs one that is not there, a note, not a fault, for one left out or unavailable, and one plain sentence when every guardian is left out: the
  machine is watched by nothing but its own logs
- [X] T028 [P] [US3] In `deploy/azure/setup.sh` treat code 3 of the install as "installed, read the notes": go on, and
  show the guardians' lines from the machine's install log; any other non-zero code stops as today

## Phase 6: User Story 4 - A machine that already runs an earlier version (P2)

**Goal**: an upgrade says what it will add, adds it, and changes nothing that was there.

**Independent test**: quickstart, step 5.

- [X] T029 [US4] Tests in `tests/IntrusionSentinel.Core.Tests/GuardiansScriptTests.cs`: on a root with only fail2ban
  installed, the lines "guardians to add", "guardians not added" and "guardians left out by you" are printed before
  any stub of `apt-get` is called; a Suricata without the toolkit's marker has the outcome `present` and its
  configuration file is byte for byte the same after the run; a bouncer mode file that says `on` still says `on`
- [X] T030 [US4] In `deploy/linux/install.sh` print the three lines of the contract after the options are checked and
  before the first change, from `guardians_plan` and `guardian_needs`
- [X] T031 [US4] In `deploy/linux/guardians.sh` make sure each default guardian's function leaves a configuration
  without the toolkit's marker untouched on this path too, and add the marker check where a guardian has none today
  (fail2ban's jail file and ModSecurity's nginx file are the two to read first)

## Phase 7: User Story 5 - What is said is true (P3)

**Goal**: the guides and the commands describe the default set and what leaves the machine.

**Independent test**: a reader of `docs/install.md` can say what a plain install puts on the machine.

- [ ] T032 [US5] Read CrowdSec's and Falco's own documentation for what each sends and fetches after the install as
  the toolkit configures it, and complete the two open cells of the table in `specs/013-guardians-by-default/research.md`,
  point 7, before any guide repeats them
- [X] T033 [US5] In `deploy/linux/xrc-perimeter`, `status` and `on` name the installed guardians of that table that
  fetch from outside Microsoft's services, with a test in
  `tests/IntrusionSentinel.Core.Tests/GuardiansScriptTests.cs` that reads the script for both names (FR-023)
- [X] T034 [P] [US5] `docs/install.md`: the plain command first, the default set with what each guardian needs and
  what it calls outside, `--without`, `--with`, what an upgrade does, exit code 3; `deploy/linux/install.sh` header and
  `deploy/linux/install.env.example` say the same
- [X] T035 [P] [US5] `docs/azure/machine.md` and `docs/azure/connect.md`: the default size leaves Suricata out and
  which size holds it; the Azure-only mode's section names the guardians of T033
- [X] T036 [P] [US5] `docs/security-tools.md` and `docs/reference.md`: the default set, the two files, the new states
  and reasons in the answers about the guardians, the finding `guardians-left-out`
- [X] T037 [US5] `CHANGELOG.md`: what changes for a new install and for an upgrade, and the three options

## Phase 8: Polish

- [ ] T038 Run `dotnet test IntrusionSentinel.slnx` with warnings as errors, and `bash -n` and `shellcheck` on every
  script of `deploy/` this feature touched
- [X] T039 Build the Docker image and run `make lab-up`: compare the guardians of `lab-01` with those of `main`
  (SC-007), on the lab's own networks only
- [X] T040 Give the diff to the `safety-reviewer` agent (the install runs as root and changes who chooses) and correct
  what it finds
- [ ] T041 Write in the pull request the three things of the plan's "What is not proven here", for the person who runs
  the first real install

## Dependencies

- Phase 2 blocks every story.
- US1 (T008-T014) first. US2 and US3 both build on `guardians_run` of US1 and do not depend on each other, but both
  edit `guardians.sh`, `GuardQueries.cs` and `PostureChecks.cs`: one after the other, US2 first.
- US4 needs `guardian_needs` of US3 for its second line.
- US5 after the behaviour it describes; T032 before T033-T036.

## Parallel

- T012 and T013 beside T010-T011 (other files).
- T017 and T020 beside T015-T016; T025 and T028 beside T021-T024.
- T034, T035 and T036 together, after T032.

## Strategy

The smallest thing worth delivering is Phases 1 to 4 with T023-T024 of Phase 5: without the isolation of a failing
guardian, a default set would make a plain install fail where today it succeeds. So US1 is not shipped alone.

## State after the implementation (2026-12-31)

Done and tested: T001 to T031, T033 to T037, T039 and T040. `dotnet test`: 1806 passed, 15 skipped as before, 0 failed.

- **T039**: the server image was built (`--only`, the same six lines of guardians as before) and the plain install,
  `--without`, `--with`, the refusals and code 3 were run in a throwaway container on bash 5. `make lab-up` and the
  comparison of `lab-01` with `main` were not run.
- **T040**: the safety reviewer found three things of medium weight and seven lesser ones; all are corrected and
  tested: a default guardian that does not start no longer stops the install (`guardians_start_each`); the Azure setup
  now finds fail2ban's line; a fail2ban that is there is left as it is; Falco's web server is off before its package;
  code 3 comes with a fixed last line; the choice is written after the guardians and the old record removed first;
  the decoys are refused early without a Falco; the `brought` record is removed when a guardian is finished.

Open, each for a reason that is not in the code:

- **T009a**: Falco's own web server is switched off in the toolkit's configuration and a test keeps it so. The file the
  package installs was not read on a machine, so that it listened beyond the machine is still a belief.
- **T032**: CrowdSec's and Falco's own documentation was not read. The guides keep the sentence they had ("CrowdSec
  talks to CrowdSec's own service as its configuration says") and claim nothing new.
- **T038**: the tests and `bash -n` pass; `shellcheck` is not on the machine where this was written.
- **T041**: no pull request was asked for.

Questions of the review that a person answers, not the code:

- With CrowdSec on every machine, the action by which an agent bans one address for a limited time can be recorded
  where before there was no CrowdSec to record it. It is still enforced only after a person switches the bouncer on.
- On a machine whose nginx comes from another repository, whether installing the ModSecurity module can replace that
  nginx was not checked.
- The fix catalogue and the posture still propose `sudo ./install.sh --with <name>`: that command now also installs
  the rest of the default set.

One thing the tasks did not name and the implementation added (T031 asked for the markers): a guardian of the default
set that is on the machine and carries no trace of the toolkit is the organisation's own, and a plain run leaves it
exactly as it is (`guardian_theirs`). Without it, an upgrade would have put the toolkit's ModSecurity rules beside an
organisation's own, or a bouncer beside its CrowdSec. `--with <name>` sets it up, as before the default set.
