# Contract: commands on the server

## `xrc-crowdsec` (root), two new verbs

### `xrc-crowdsec covering <address|network>`

CrowdSec answers with whole alerts: the executor keeps only the bans whose value covers the address, because the alert of an
imported list holds all its addresses.

For a network, its first address is looked up: the network's own ban covers it. `undo` uses this, and then picks the ban by the
action's id, never by what `actions.json` says.

Prints CrowdSec's JSON of the alerts whose bans cover the address, and nothing else on either stream when it succeeds.

- Exit 0: the output is JSON (`[]` when there is none).
- Any other exit: the bans cannot be read. It gives up after 20 seconds.
- Refuses anything that is not an IPv4 or IPv6 address or network.

### `xrc-crowdsec lift <address|network> <id>...`

Removes the bans with these CrowdSec ids, then the automatic bans of the same value (by value and origin).

- The ids are digits only, at least one. The address or network is checked as in `unblock`.
- It writes one line for each removal in the existing block history.
- Exit 0 only if every ban named by id was removed. A failure on the automatic bans is only a warning: CrowdSec would put them
  back anyway while it still sees the attack.

`block`, `unblock`, `blocks` do not change. `unblock` stays a person's command and removes **every** ban that covers the address,
its network's included; its help now says so.

## `xrc-actions` (root)

| Command | Change |
|---|---|
| `status` | under a waiting unblock: why a person decides, and the bans an approval would remove |
| `approve <id>` | shows the same list before asking; accepts a request that started to wait at the second check; applies only what it showed |
| `reject <id>` | accepts it too |
| `undo <id>` | removes that ban only, by its id |
| `off --undo-all` | removes only the bans that the executor's record attributes to an agent |

`approve` prints `actions show <id>`, whose last line is a code of the action and of the bans to remove, and gives the code back
to the executor with `--seen`. If the action or the bans changed meanwhile, the executor refuses, changes nothing and asks to
run `approve` again. An id that appears twice in `actions.json` is not accepted. Text from `actions.json` is printed without
control characters. `undo` uses the executor's record alone.

Text shown for a waiting unblock (Italian, like the rest of the command):

```text
act-0000000000e1  2026-12-26 19:00Z  awaiting-approval  unblock           203.0.113.7  decide: persona  chiave: act
    perché: un blocco deciso da una persona copre l'indirizzo
    se approvi, togli: 203.0.113.0/24 (tutta la rete, act-0000000000b1, deciso da una persona, fino al 2027-01-02 19:00Z)
    se approvi, togli: 203.0.113.7 (messo a mano sul server, fino al 2026-12-28 19:00Z)
    decidi: sudo xrc-actions approve act-0000000000e1   |   sudo xrc-actions reject act-0000000000e1
```
