# Tasks: A private way in for an application

**Input**: [spec.md](./spec.md), [plan.md](./plan.md), [research.md](./research.md), [contracts](./contracts/),
[quickstart.md](./quickstart.md). There is no data model: the feature keeps no data of its own.

An agent writes the files and runs the tests. It never deploys to Azure and never runs what-if: T017 to T020 are a
person's. Tests come first in each story.

## Phase 1: Setup

- [x] T001 Add `mcp-site.sh` to the package in `deploy/package.sh`, next to `dashboard.sh`, and to any workflow in `.github/workflows/` that lists the package's files

## Phase 2: User Story 1 - the install publishes the MCP server (P1)

**Independent test**: step 1 of [quickstart.md](./quickstart.md), by a person; the script's tests, by anyone.

- [x] T002 [US1] Tests first, in `tests/IntrusionSentinel.Core.Tests/McpSiteScriptTests.cs`: the site's text as in [contracts/install.md](./contracts/install.md) (only `/intrusion-mcp/`, `allow` then `deny all` in the `server` block, 404 elsewhere, `server_tokens off`, `keepalive_timeout 60s`, `X-Real-IP`, no key in the file); the functions run with a stub of nginx: another site on 443 found in `nginx -T`, our own site not counted as another, a refused configuration removes the site after its reason is read, a file without our first line is never rewritten or removed (FR-002, FR-004, FR-006, FR-007, FR-010, FR-011)
- [x] T003 [US1] Tests for what is refused, in the same file: no range, a malformed one, `0.0.0.0/0`, `::/0`, a network wider than /8 or /32, one of the two certificate variables alone (FR-003)
- [x] T004 [US1] `deploy/linux/mcp-site.sh`: `mcp_site_publish`, `mcp_site_remove`, `mcp_other_site_on_443`, the site's text, the certificate (the page's, made if missing, or `MCP_CERT` and `MCP_CERT_KEY`), `nginx -t` before the reload, the lines of the contract (FR-001, FR-002, FR-004 to FR-011)
- [x] T005 [US1] `deploy/linux/install.sh`: `MCP_ALLOW`, `MCP_CERT`, `MCP_CERT_KEY` in the header, in `ENV_KEYS_RE` and in the checks made before anything changes, with the rules of `TRUSTED_SOURCES` in one shared function; source `mcp-site.sh`; publish, remove or leave; the printed block stays when nothing is published, with one line that says how to publish instead (FR-001, FR-003, FR-008, FR-009, FR-012)
- [x] T006 [P] [US1] `deploy/linux/install.env.example`: the three variables, commented out
- [x] T007 [US1] `deploy/linux/xrc-check`: the line for the site, with a test of its text beside the existing tests of `xrc-check` (FR-013)
- [x] T008 [US1] Give the diff of T004 to T007 to the `safety-reviewer` agent and correct what it finds

## Phase 3: User Story 2 - the template creates the private way in (P2)

**Independent test**: steps 2 to 5 of [quickstart.md](./quickstart.md), by a person; the template's tests, by anyone.

- [x] T009 [US2] Tests first, in `tests/IntrusionSentinel.Core.Tests/Cloud/SentinelVmTemplateTests.cs`, reading `deploy/azure/sentinel-vm.bicep` as text: `privateLink` defaults to false; every new resource is under `if (privateLink)`; the rule and the probe name port 443 and no other; the probe is TCP; `visibility` and `autoApproval` have empty lists; `enableProxyProtocol` is false; no new `publicIPAddresses`, `securityRules` entry or `roleAssignments`; the machine resource's text is unchanged from before (compared with a stored hash of that block); the card keeps its public address; the three outputs are empty when off (FR-014 to FR-021)
- [x] T010 [US2] `deploy/azure/sentinel-vm.bicep`: parameters `privateLink` and `privateLinkPrefix`; the network's second range and subnet, the card's back-end pool, the load balancer and the Private Link service as in [contracts/template.md](./contracts/template.md); the three outputs; the header comment (FR-014 to FR-023)
- [x] T011 [US2] Check every property name of T010 against Microsoft's template reference for `Microsoft.Network/loadBalancers` and `Microsoft.Network/privateLinkServices` at the API version used, and write what was confirmed at the end of `specs/011-private-way-in/research.md`: no property is written from memory
- [x] T012 [US2] Give the diff of T010 to the `safety-reviewer` agent and correct what it finds

## Phase 4: User Story 3 - the guides say what is built (P3)

- [x] T013 [P] [US3] `docs/azure/architecture.md`: the steps for the machine's side now name the parameter and `MCP_ALLOW`; the table "What the template creates, and what you add" moves the load balancer, the Private Link service and the site to the left; the note at the top says which parts no person tried yet (FR-026, FR-027)
- [x] T014 [P] [US3] `docs/azure/machine.md`: the two parameters and the three outputs in their tables, the approval of a connection, how to remove the private way (FR-026)
- [x] T015 [P] [US3] `docs/install.md` and `docs/reference.md`: `MCP_ALLOW`, `MCP_CERT`, `MCP_CERT_KEY`, the site, what the install says, the line of `xrc-check`; the place "Where it answers" says that the install can publish (FR-026)
- [x] T016 [US3] `CHANGELOG.md`, under Unreleased

## Phase 5: A person, on a real subscription

- [ ] T017 Step 1 of the quickstart on a machine: the site published, refused outside the range, removed
- [ ] T018 Steps 2 and 3: what-if with the switch off (no change) and on (card and network modified, not replaced), then the deployment
- [ ] T019 Steps 4 and 5: a private endpoint waits, is approved, is answered with a read key; the watch still reads the logs
- [ ] T020 After T017 to T019, remove "untried" from the guide where it was tried, in a change of its own

## Requirements without a task of their own

- FR-005 (the key check stays), FR-024 and FR-025 (people and agents): nothing in the server, its tools or its keys is
  changed by any task; T002 checks that the site carries no key and T009 that the template gives no role.
- FR-022 (the machine is not replaced): only a person's what-if shows it (T018).

## Dependencies

- T001 before a release, not before the rest.
- User Story 1 (T002 to T008) and User Story 2 (T009 to T012) do not depend on each other and can go in parallel; a
  private way leads nowhere until both are on a machine.
- User Story 3 after the two it describes.
- Phase 5 after the merge, by a person.

## MVP

User Story 1 alone: a person publishes the MCP server with one variable, for the ranges they name, on any machine.
