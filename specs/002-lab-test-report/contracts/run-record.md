# Contract: the run record

`/lab/runs/runs.jsonl` in the attacker, `/var/lib/lab-runs/runs.jsonl` in `lab-01` (read-only). UTF-8, one object per line, no
other fields.

```json
{"v":1,"event":"start","run":"run-1a2b3c4d5e6f","step":1,"scenario":"ssh-fast","at":"2026-12-27T10:00:00Z","expectations":"<sha256>","tests":[{"id":"ssh-brute-force","sources":["203.0.113.20"],"signal":"type:SshBruteForce","launched":10,"blockExpected":true}]}
{"v":1,"event":"end","run":"run-1a2b3c4d5e6f","step":1,"at":"2026-12-27T10:00:21Z","result":"finished","observed":{"accepted":0,"refused":5,"noAnswer":5}}
```

| Field | Rule |
|---|---|
| `run` | `run-` and 12 hexadecimal digits, random |
| `step` | 1 to 50; 1 for a scenario that does not chain others |
| `scenario` | an id in the expectations |
| `at` | UTC, to the second |
| `expectations` | the SHA-256 of `expectations.json`: a step with another value is counted apart and not judged |
| `sources` | addresses in 198.51.100.0/24, 203.0.113.0/24 or 192.0.2.0/24 |
| `observed` | counts, 0 to 100,000 |

- The attacker writes nothing for a run against an external server.
- No path, body, user agent, account, password, title or log text, ever.
- The attacker keeps the latest whole runs, at most 200 runs, 1,800 lines and 900 KiB: it writes a new file and renames it. So the
  reader's limits never cut a file that the attacker wrote.
- A failure to write the record is said in the console and does not stop the scenario.
- The reader takes at most 1 MiB and 2,000 lines, the newest.
