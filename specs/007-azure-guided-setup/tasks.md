# Tasks: A complete setup on Azure after one sign-in

**Input**: [spec.md](./spec.md), [plan.md](./plan.md)

## On the machine

- [x] T001 [US2] Tests, then `HostProposal` in `src/IntrusionSentinel.Core/Cloud/HostProposal.cs`: the three groups and the internal addresses, exact match only, new resources, already approved hosts (FR-007 to FR-012); tests in `tests/IntrusionSentinel.Core.Tests/Cloud/HostProposalTests.cs`
- [x] T002 [US2] Tests, then `AzureEnvFile` in `src/IntrusionSentinel.Server/Cloud/AzureEnvFile.cs`: reads and writes the approved hosts of a settings file, numbered in order, the other lines untouched. Written in place, so that the file keeps its owner, group and permissions: not atomic; tests in `tests/IntrusionSentinel.Core.Tests/Cloud/AzureEnvFileTests.cs`
- [x] T003 [US2] `azure hosts list|add|remove|set|propose` in `src/IntrusionSentinel.Server/Cloud/AzureCommand.cs`, in pages that fit 4 KB, hosts shown so that they cannot be clicked; tests next to the command's
- [x] T004 [US1] `azure init` in `src/IntrusionSentinel.Server/Cloud/AzureCommand.cs`: writes workspace, name, identity and the key's fingerprint for the first watch or a named one, choosing a free port; never a secret in its answer (FR-004, FR-017, FR-018)
- [x] T005 [US4] `deploy/linux/xrc-check`: is the setup whole, with the reason and the fix for each part that is off; in `install.sh` and `package.sh`; run at the end of `install.sh` (FR-019, FR-020)

## On the person's computer

- [x] T006 [US1] `deploy/azure/setup.sh`: what was found (organisation, subscriptions, workspaces), the questions, never a command for the person (FR-001 to FR-003); a stand-in `az` and its stored answers in `tests/`
- [x] T007 [US3] In `setup.sh`: what the person may do, read before it is needed; the roles given, or one request printed and saved (FR-013 to FR-016)
- [x] T008 [US1] In `setup.sh`: the machine (preview, yes, create), the install on it, `azure init`, the keys made locally (FR-004 to FR-006, FR-017, FR-018)
- [x] T009 [US2] In `setup.sh`: the host names of the resources from Resource Graph, the proposal from the machine, the person's yes, `azure hosts set` (FR-007 to FR-012)
- [x] T010 [US1] In `setup.sh`: the Teams channel as a protected parameter, the start of the watch, `xrc-check`, the report

## Polish

- [x] T011 `docs/azure.md` and `docs/azure-vm.md` rewritten around the setup; the steps by hand move to `docs/reference.md` (FR-022); `CHANGELOG.md`
- [x] T012 `dotnet test`; the diff to `safety-reviewer`; correct what it finds. Corrected: what Azure returns is checked here and travels to the machine encoded, so that no name can become a command there; a name someone chose on a resource (a custom domain) is its own group and never proposed; one property for each kind of resource, not every property of every kind; a yes before working on a machine that exists, before an install, before the roles, which are listed first; Azure's patterns are no longer expanded into file names; the names of people are checked and the request uses single quotes; the release, the repository and the workspace's id are checked; approved hosts are added, never replaced; a called host that is no host name is shown; the keys go to the terminal and are shown after the machine stored their fingerprints; the command that carried the Teams address is removed on every way out; lines of approved hosts written by hand in another way are seen; `xrc-check` asks Azure as the service's user. Left: the settings file is written in place, to keep its owner and group, so an interrupted write can leave it incomplete (T002 says so)
- [ ] T013 A person runs the setup on a real subscription; the guide says what was tried
