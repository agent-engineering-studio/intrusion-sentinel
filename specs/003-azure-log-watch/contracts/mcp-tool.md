# Contract: `intrusion_cloud_alerts`

Read-only. Offered only with `Server:Mode=azure`, where it is the only tool. Same answer: `GET /api/cloud?hours=`.

Input: `hours` (default 24, 1 to 720).

| Field | Meaning |
|---|---|
| `experimental` | `true` until the rules are confirmed on real data |
| `healthy` | `true` only when every source that is on is `ok` |
| `sources[]` | `id`, `status` (`ok`, `silent`, `unreadable`, `waiting`, `incomplete`), `lastRead`, `lastData`, `error`, `lastCut` |
| `signals[]` | `rule`, `severity`, `subject`, `first`, `last`, `count` (of one reading), `details`, `check` |
| `alertsOn` | whether messages leave: a bot is configured and does not refuse them |
| `rulesOff[]` | the rules that are not running, for lack of a source or of a list |
| `untrusted`, `note` | the fields an attacker may have written |

Rules: `unapproved-host`, `insecure-call`, `internal-address`, `unapproved-database`, `configuration-burst`, `defender-alert`,
`new-sql-login`, `waf-sql-injection`.
