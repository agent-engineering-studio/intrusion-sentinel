# Contract: what agents and the page see

No new tool, endpoint, field, key or setting. Values change for `unblock` only.

| Where | Agent's ban | Person's ban |
|---|---|---|
| `intrusion_act`, `POST /api/actions` | `decidedBy: agent`, `status: queued` | `decidedBy: person`, `status: awaiting-approval`, a note: nothing has changed, and the command a person runs |
| `actions[]` of an investigation | `decidedBy: agent` | `decidedBy: person`, and `why` with the reason, although `possible` is true |
| `intrusion_actions`, `GET /api/actions` | as above | as above, also when the request started to wait at the second check |
| A2A `act`, `tasks/get` | `working`, then `completed` | `input-required`, `metadata.decidedBy: person` |
| The page | "the agent decides" | "a person decides", the reason, the command to approve |
| Telegram | said, as today | not said as "an agent acted alone" |

- `unblock` is offered in `actions[]` also when only the address's **network** is banned by an action.
- `actions[].existingId` and `status` for `unblock` refer to a request still open, not to a finished one.
- With no ban put by an action: HTTP 409, `target-refused`, `no ban put by an action is active on this address`. The text is
  followed by: a person can remove a ban put by hand on the server.
- `detail` stays in the list of untrusted fields.

The descriptions of `intrusion_act` and of A2A's `act` say: the agent removes alone only a ban an agent decided; if a person
decided a ban that covers the address, the request waits for a person.
