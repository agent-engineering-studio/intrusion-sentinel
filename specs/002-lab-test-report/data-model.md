# Data model: lab test report

Formats: [run record](contracts/run-record.md), [expectations](contracts/expectations.md), [answer](contracts/mcp-tool.md).

## `ScenarioExpectation` (from `expectations.json`)

| Field | Meaning |
|---|---|
| `scenario` | the id in `scenarios.py` |
| `nothingToDetect` | true: no tests, only the "unexpected signal" note |
| `steps` | for `full-night`: the scenarios it chains; its tests are theirs |
| `sources[]` | only with `nothingToDetect`: where an unexpected signal would come from |
| `tests[]` | see below |

`TestExpectation`: `id`, `sources[]`, `signal` (`type:<AttackType>` or `finding:<id>`), `needs[]` (guardians that must work to see
it), `blockers[]`, `blockExpected`, `count` (`web`, `ssh`, `none`), `launched`, `requires` (`ssh-password`, `login`, `vpn` or none), `findings[]`
(posture findings that may explain a gap, in order), `loginFrom` (the address that must have logged in, when it is not the source).

## `RunStep` (from `runs.jsonl`, after the checks)

`runId`, `step`, `scenario`, `startedAt`, `endedAt` (null: still going or interrupted), `result` (`finished`, `failed`), `observed`
(counts: `accepted`, `refused`, `noAnswer`).

A line is **rejected** and counted when: it is not one JSON object with exactly the known fields; an id, scenario, source, signal or
value is not on its list; the signals differ from the expectations; it ends before it starts, or is more than 60 seconds in
the future; a second `start` or `end` for the same step.

A step written for another version of the expectations is skipped and counted apart (`otherVersionLines`), not rejected. So is the
first step when the reader's limits cut its `start`.

## `GuardianSample`

| Field | Values |
|---|---|
| `time` | when it was taken |
| `guardians[]` | `name`, `status` (`ok`, `stopped`, `log-unreadable`, `missing`), `mode` |
| `sshPasswords` | whether sshd accepts passwords; null when not known |

Consecutive equal samples are kept as one interval.

## `TestResult` (kept in `lab-tests.json`)

| Field | Values |
|---|---|
| `outcome` | the five of the spec |
| `reason` | null, or for `inconclusive`: `already-banned`, `overlapping-run`, `run-failed`, `run-interrupted`, `guardian-state-unknown`, `finding-already-open`, `attack-did-not-take-place` |
| `reported[]` | attack types or finding ids seen from the sources |
| `blockedBy` | a guardian or null; `blockedAt`, `succeededAt`, `blockTooLate` |
| `blocked` | requests the web firewall refused, or null when it only watches. It is a block only if it refused every attack seen |
| `launched`, `seen`, `countComparable`, `partial` | see [research R6](research.md) |
| `gapGuardian`, `gapState` | for `missed-guardian-gap` |
| `disagreement` | true when the attacker saw no answer and the server shows no block, or when the attacker got in and the server shows no login |
| `actor` | `nobody`, `administrator`, `developer`, `repeat-the-test` |
| `finding`, `fix` | ids, or null |

## How the outcome is chosen

The first row that matches wins.

| Condition | Outcome |
|---|---|
| the source was banned when the test started | `inconclusive`, `already-banned` |
| another test overlaps ([R7](research.md)) | `inconclusive`, `overlapping-run` |
| the signal was reported, and a listed blocker acted before success | `detected-and-blocked` |
| the signal was reported | `detected-not-blocked` |
| the finding cannot be told apart from an earlier one | `inconclusive`, `finding-already-open` |
| the step failed or was interrupted | `inconclusive`, `run-failed` or `run-interrupted` |
| the attack did not get what it `requires`, and the guardian that would show it (sshd, wireguard) worked throughout | `inconclusive`, `attack-did-not-take-place` |
| a guardian in `needs` was missing, stopped or unreadable | `missed-guardian-gap` |
| the state of a guardian in `needs` is unknown | `inconclusive`, `guardian-state-unknown` |
| otherwise | `missed-rule-gap` |

A campaign's test has several sources: the signal counts if reported for at least one, and `already-banned` applies if any was
banned.

What counts, corrected after the safety review:

- A ban stops only what comes after it: one in the last second of the run, or later, is `blockTooLate`.
- A fail2ban ban counts only from a jail that closes the attacked service: SSH jails for SSH, web jails for the web, `recidive` for all.
- `attack-did-not-take-place` for a login needs the server's evidence: passwords off, a refused login or a ban. With no sign of either, or when the
  attacker says it got in, the reason is `guardian-state-unknown`. A refused VPN key leaves no evidence: there the attacker's failure is enough.
- With nothing to detect, a VPN handshake from the scenario's address is always an unexpected signal (`vpn-handshake`).

## Finding and fix

- `detected-not-blocked` with a block expected: the first id in `findings` that is open in the posture.
- `missed-guardian-gap`: `guardian-stopped-<name>` or `log-unreadable-<name>`; if missing, `fail2ban-missing`, `waf-missing`,
  `ids-missing`, `host-monitor-missing` or `firewall-off`, by guardian. Only if open.
- `fix`: the catalogue action whose `Fixes` has that finding, or null. A `missed-rule-gap` never has either.

## Comparison

With the latest earlier run of the same scenario and test id whose outcome is not `inconclusive`: `comparedWith` and
`previousOutcome`. Order, best first: `detected-and-blocked`, `detected-not-blocked`,
then the two missed outcomes, which are equal. Better is `improved`, lower is `worse`. If equal, `seen` decides when both counts are
comparable and `launched` is the same, then `blocked`. A latest run that is `inconclusive` is `not-comparable`, except
`attack-did-not-take-place`: `improved`, because in the run it is compared with the attack took place. Only `inconclusive` earlier
runs: `not-comparable`. No earlier run: `first-run`. It is computed when the report is read.

## Life of a run

```text
start line ──> running ──end line──> settling (75 s) ──> judged, never changed
                  └── 15 minutes without an end ───────> judged (interrupted)
```

The store keeps the latest 100 judged runs. A damaged file is moved aside, as the proposals' is.
