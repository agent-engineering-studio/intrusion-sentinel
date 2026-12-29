# Research: lab test report

**Date**: 2026-12-27 | **Plan**: [plan.md](plan.md)

From reading the code. Nothing was measured on a running lab: points marked **to confirm** belong to the lab check.

## R1. Where the expectations live

- **Decision**: one file, `lab/attacker/expectations.json`, copied into the attacker's image and into the `lab` target of the
  server's image. The record names the scenario and repeats the expected signals; the toolkit accepts them only if they match its copy.
- **Rationale**: one truth for both sides. The product's code holds no list of lab scenarios, and the `server` target does not
  receive the file.
- **Alternatives considered**: a list in C# and one in Python (they drift); trusting the record's expectations (the attacker's
  container would decide what counts as missed).

## R2. How the record reaches lab-01

- **Decision**: a named volume `lab-runs`, read-write in `attacker`, `:ro` in `server`, mounted at `/var/lib/lab-runs`, outside the
  service's `StateDirectory`. One JSON object per line; a `start` line and an `end` line for each step.
- **Rationale**: the pattern of `tunnel-state`, whose comment explains that a read-only mount inside the StateDirectory stops the
  service. Appending lines leaves a readable file after a crash.
- **Alternatives considered**: an endpoint on the toolkit (a new way to write, excluded by FR-005); reading the console's API from
  `lab-01` (a new connection from the server to the attacker).

## R3. Which guardians were working during a run

No history of the guardians' state exists: `IHostInspector.Inspect` describes the present.

- **Decision**: the service asks `Inspect` every 10 seconds (its facts are read again after 30, and a sample has the time of the
  facts) and keeps the changes for 24 hours. A guardian worked during a test if
  every sample in the period, plus the last one before and the first one after, says so. Neighbouring samples count only within 45
  seconds of the period. No sample, or samples that disagree: the state is unknown, unless one of them shows a failure inside the
  period.
- **Rationale**: many scenarios last about a second, so samples inside the period may not exist.
- **Alternatives considered**: the state when the report is read (wrong after a fix, and forbidden by FR-012); systemd's journal
  (more privileges).

## R4. Detection

- **Decision**: ask `IntrusionQueries` for the source's report over the test's own period, and look for the expected type in
  `AttackTypes`. For a posture finding, ask `GuardQueries.Posture` with the run's own period.
- **Rationale**: it is what the page and the agent see, so the report cannot disagree with them. `vpn-unexpected-country` fires on
  the last handshake within the period asked, so a run repeated within a week is still judged.
- **Alternatives considered**: matching raw log events (a second detection engine).

## R5. Block

| Evidence | Counts as a block when |
|---|---|
| fail2ban `Ban` of the source | inside the period, before the attack succeeded |
| Firewall `[UFW BLOCK]` line | the test's expectation names the firewall: port scans, industrial and AI port probes |
| ModSecurity alert | ModSecurity was in `blocking` mode |
| CrowdSec decision | its bouncer was `blocking` |

- **Decision**: each test lists the guardians that may block it (`blockers`). A dropped packet of the initial scan therefore does not
  make a later password attack "blocked".
- **Succeeded** is the first of: an accepted login from the source, a Falco alert tied to it, a Suricata alert on a connection to
  its controller, a VPN handshake from it.
- Steps that need the attacker to be already inside (`inside`, `agent-inside`, `backdoor`, the decoy file) expect no block.

## R6. Attacks launched and seen

- **Decision**: only three ways to count, named in the expectations: `web` (requests), `ssh` (logins tried), `none` (not comparable).
  For `web`, a WAF alert and an access-log line with the same method and path within two seconds are one attack, paired one to
  one; what is left unpaired adds up. fail2ban, CrowdSec and Suricata lines are not counted: they describe the same requests.
- Fewer seen than launched, with the source banned during the test, or more seen than launched: not comparable.
- **Rationale**: the existing analyzer takes the larger of the two counts, which is right for "how many attempts" but would hide a
  request seen by one guardian only. Port scans, floods and Metasploit's modules have no fixed number of attacks.

## R7. The full night and overlaps

- **Decision**: each step of `full-night` is recorded with its own scenario and period, under the same run id. Tests overlap when
  their periods cross, they share a source **and** they share an expected signal. The tolerance (5 seconds each side) never reaches
  into another step from the same source.
- **Rationale**: in the night, `intrusion`, `inside` and `backdoor` share 198.51.100.213 but expect different signals, so all three
  can be judged. The night's sources are otherwise distinct.

## R8. The attack that could not take place

Once SSH refuses passwords, `intrusion` cannot get in: `LoginAfterFailures` never appears. The password attacks (`ssh-fast`,
`msf-ssh`, `campaign`) may leave no failed password in the log at all. Calling either a rule gap would be wrong.

- A ban before the login has the same effect on `LoginAfterFailures`. The wrong passwords, which the analyzer already reports as
  `SshBruteForce`, are therefore a second test of `intrusion`, and that one can be blocked.
- **Decision**: an expectation may say what the attack `requires`: `ssh-password` (sshd accepts passwords, sampled with the
  guardians), `login` or `vpn` (the server shows that success). If the attacker launched it, the server refused it, the service was
  running and the source was not banned at the start, the test is `inconclusive` with the reason
  `attack-did-not-take-place`. Compared with a run where it took place, it is `improved`. The spec was updated to say so.
- **Alternatives considered**: `detected-and-blocked` (nothing was detected, and no guardian blocked it).

## R9. When a run is judged

- **Decision**: 75 seconds after its end, on the next 10-second tick. A run with no `end` line after 15 minutes is interrupted.
- **Rationale**: the VPN's state is written every minute, and the logs are cached for 10 seconds. The sum stays under two minutes.
- **To confirm**: that ModSecurity, Falco and Suricata write within that time on the lab.

## R10. Offering the tool only in the lab

- **Decision**: at start, in `logs` mode only, read the marker; if it is valid, register the service and `WithTools<LabTools>()`.
- **Rationale**: a tool that is not registered is neither listed nor callable. The marker is part of the image, so it does not
  change while the service runs.
- **Alternatives considered**: a tool that always exists and answers "not a lab" (contradicts FR-019).
