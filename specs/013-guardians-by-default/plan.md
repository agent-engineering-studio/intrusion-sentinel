# Implementation Plan: The guardians, installed on every machine

**Branch**: `013-guardians-by-default` | **Date**: 2026-12-31 | **Spec**: [spec.md](./spec.md)

## Summary

`deploy/linux/install.sh` installs a default set of guardians when no one is named: fail2ban, CrowdSec, Suricata,
Falco, ModSecurity and the audit. A person leaves one out with `--without`, and the choice is kept on the machine.
Before each guardian the install checks what it needs; one that cannot run or fails does not stop the others. The
install writes one line for each guardian to a file of root's, and the server, the check and the posture read it, so
that "missing" becomes "left out by a person", "cannot run here" or "failed", each with its reason.

## Technical Context

**Language/Version**: bash (the install, the check, the guided setup); C# on .NET 10 (Core and Server, and the tests) |
**Dependencies**: none new | **Storage**: two small text files in `/var/lib/sentinel-toolkit`, written by root |
**Testing**: xUnit; the script's functions run with stubs of apt, systemctl and the guardians' own installers, in a
throwaway folder, as `DecoyScriptTests` and `McpSiteScriptTests` do; Core tests for the states and the posture |
**Platform**: Debian or Ubuntu with the package | **Constraints**: no guardian in blocking after the install that was
not before; no new open port; the lab's test server and the Docker image keep their set

## Constitution Check

| Principle | Result |
|---|---|
| I. Controlled paths | Pass. No MCP tool is added, no key role or action changes. `intrusion_guardians` and `intrusion_posture` stay read-only and gain states and a reason. Only a person, as root on the machine, installs or leaves out |
| II. Logs are untrusted | Pass. The reason shown for a guardian is a code from a fixed list plus numbers the install measured. No text from a package's output or from a log reaches the file, the server or an agent |
| III. A test for every detection | No parser, rule or attack type is added. The new posture finding and the new states have Core tests |
| IV. Defensive and lab-only | Pass. No scenario, no check of the attacker, no target changes. `lab-01` keeps its guardians (SC-007) |
| V. The core stays pure | Pass. The Server reads the two files and gives Core the facts |
| VI. Documentation follows behaviour | Pass. `docs/install.md`, `docs/security-tools.md`, `docs/azure/machine.md`, `docs/azure/connect.md`, `docs/reference.md`, `CHANGELOG.md` |

For a person to approve: this feature changes **who chooses** what is installed. After it, the install chooses and a
person takes away; an upgrade adds what is missing (the owner's answer of 2026-12-31).

## Decisions

Details are in [research.md](./research.md).

1. **The default set** is one line in `guardians.sh`: `GUARDIANS_DEFAULT="fail2ban crowdsec suricata falco modsecurity
   audit"`. WireGuard, the egress filter, the decoys and `xrc-remediate` stay on request (`--with`).
2. **Three options.** `--with a,b` adds to the default set, as a person reads it today. `--without a,b` leaves out and
   remembers. `--only a,b` installs exactly that list and remembers nothing: for the Docker image and the lab, which
   run the install again at every start. The same three as `GUARDIANS_WITH`, `GUARDIANS_WITHOUT` in the settings file;
   `--only` has no setting. `--with x` for a guardian that was left out installs it and forgets the choice.
3. **The choice of a person** lives in `/var/lib/sentinel-toolkit/guardians-left-out.tsv`: name and day. Root writes
   it, the service only reads it.
4. **The outcome** of every run lives in `/var/lib/sentinel-toolkit/guardians.tsv`, rewritten whole: name, outcome
   (`installed`, `present`, `left-out`, `unavailable`, `failed`), reason code, two numbers, day. The codes are a fixed
   list: `memory`, `kernel`, `no-web-server`, `web-server-broken`, `needs-other`, `install-failed`.
5. **What each one needs, checked first** (`guardian_needs`): Suricata, total memory of at least 6 GB; Falco, a kernel
   with BTF; ModSecurity, an nginx that passes its own test. A guardian a person named with `--with` skips the memory
   check and is installed with a warning: a person's request wins over a threshold.
6. **One guardian does not stop the others.** Each default guardian runs in a subshell with its own error handling;
   the result is recorded and the loop goes on. A guardian named with `--with` that fails still stops the install, as
   today: a person asked for exactly that.
7. **A failed guardian is not started.** If this run installed its package, its service is stopped and disabled, so
   nothing half-configured runs. The functions are idempotent already: the next run finishes it.
8. **The end of the install**: one line for each guardian of the set, then exit 0 when every guardian is installed,
   present, left out or unavailable, and exit 3 when one failed. The outcome file is what a program reads.
9. **An upgrade is a run like any other.** Before anything changes it prints the guardians it will add. It adds them
   in detection. A guardian of the set that is on the machine with no trace of the toolkit (no marker, no file of
   ours) is the organisation's own: a plain run does not call its function at all, does not start it, and gives it the
   outcome `present`. A guardian this toolkit began to install is recorded first (`brought/<name>`), so that a run
   that failed half-way is finished by the next and not mistaken for the organisation's.
10. **The server.** `GuardianStatus` gains `outcome`, `reason` and `leftOutSince`; its status gains `left-out` and
    `unavailable`. The posture keeps the `*-missing` findings for a guardian that cannot run or failed, with the reason
    and the measured numbers as evidence, and replaces them, for the guardians left out, with one finding of low
    severity, `guardians-left-out`, that names them and the day. The page shows the new states.
11. **`xrc-check`** says one line for each guardian of the set, from the same file.
12. **The Azure-only mode.** `xrc-perimeter status` and `on` name the guardians installed on this machine that fetch
    from outside Microsoft's services: CrowdSec (its hub, the community's signals and blocklist) and Suricata (its
    rules). The mode still does not touch them; it says so.
13. **The guided setup on Azure** runs the plain install and treats exit 3 as "installed, read the notes". The template
    keeps `Standard_B2s`; its guide says that this size leaves Suricata out and that 8 GB holds it.
14. **The Docker image and the lab** pass their list with `--only`, at build and at every start.

## Project Structure

```text
deploy/linux/guardians.sh          GUARDIANS_DEFAULT, guardian_needs, guardians_plan, guardians_run, the two files
deploy/linux/install.sh            --without, --only, the settings, the plan said first, the outcomes, exit 3
deploy/linux/install.env.example   GUARDIANS_WITH, GUARDIANS_WITHOUT
deploy/linux/xrc-check             one line for each guardian of the set
deploy/linux/xrc-perimeter         the guardians that fetch from outside
deploy/azure/setup.sh              the plain install; exit 3
deploy/docker/Dockerfile, deploy/docker/files/usr/local/sbin/xrc-docker-start    --only
src/IntrusionSentinel.Core/Guard/  GuardQueries.cs (states), PostureChecks.cs (findings), HostFacts.cs (the facts)
src/IntrusionSentinel.Server/      the reader of the two files; wwwroot/index.html (the states on the page)
tests/IntrusionSentinel.Core.Tests/GuardiansScriptTests.cs (new), PostureTests.cs, the guardians' tests
docs/install.md, docs/security-tools.md, docs/azure/machine.md, docs/azure/connect.md, docs/reference.md, CHANGELOG.md
```

## Order

After specification 012 is merged: it changes `install.sh`, `xrc-check` and the same guides. This feature starts from
`main` with 012 in it.

## What is not proven here

- **The guardians on a real machine.** The tests run the install's functions with stubs. That CrowdSec, Suricata,
  Falco and ModSecurity install and start together on a clean Ubuntu 24.04 is first seen in the Docker image's build
  and on a person's install.
- **The 6 GB threshold.** It sits between the two sizes the guides already name. Nobody measured Suricata beside the
  other guardians on 4 GB. A person may move it after a real install.
- **The time of the install on Azure.** Four more packages go through Azure's own agent; the guided setup's wait may
  need to grow. Seen on the first real run.
