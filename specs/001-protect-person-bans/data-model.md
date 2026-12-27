# Data model: a person's ban is lifted only by a person

No file changes format. Existing `actions.json` and `decisions.jsonl` stay valid (FR-016, FR-017).

## `ActiveBan` (read from CrowdSec, never stored)

| Field | Meaning |
|---|---|
| `Id` | CrowdSec's id: what a removal uses |
| `Value` | the address or the network |
| `IsNetwork` | true for a network |
| `Origin` | `cscli`, `crowdsec`, `CAPI`, `lists`, `console`… |
| `ActionId` | the `act-…` at the end of the reason, or none |
| `EndsAt` | now plus the remaining duration; zero or less means ended, and the ban is left out |

`Owner` (computed, see [research R4](research.md)): `Agent`, `Person` or `Automatic`. **Put by an action**: the ban
has an `ActionId`. If the executor's record does not confirm it, the ban is still put by an action, and its owner is `Person`:
the request waits.

## Who decides an unblock

The first row that matches wins.

| Bans that cover the address | Web service | Executor |
|---|---|---|
| cannot be read | — | wait for a person |
| none put by an action | refuse | refuse; the reason mentions a hand-made ban, if there is one |
| at least one person's | a person | wait for a person |
| only agent's (and automatic) | the agent | apply |

The web service sees only the bans put by actions. The executor sees them all, and its result is final.

## Unblock request: states

```text
request ──> queued ──run──> applied
              │  ├────────> refused | failed | expired
              │  └────────> awaiting-approval        (new: written by the executor)
request ──> awaiting-approval ──approve──> approved ──> applied | refused | failed
                              └─reject───> rejected
```

- An action with an `awaiting-approval` event is decided by a person, whatever `actions.json` says.
- `awaiting-approval` does not expire. It is not a decision: `approve` and `reject` still accept the action.
- If the bans cannot be read at `approve`, nothing is recorded and the request keeps waiting.
- `applied` closes an `unblock`; for a ban it still means "in force".

## Records written when bans are removed

- One `undone` event for each action whose ban was removed, with who did it.
- One `applied` event for the unblock. Its detail names each ban removed; a hand-made one by its value and end.
- If a removal fails midway: `undone` for what was removed, and `failed` for the request with what is left.
