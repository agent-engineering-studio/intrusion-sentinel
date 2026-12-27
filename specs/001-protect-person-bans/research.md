# Research: a person's ban is lifted only by a person

**Date**: 2026-12-26 | **Plan**: [plan.md](plan.md)

CrowdSec's behaviour was measured on the version in the lab image (CrowdSec 1.8.3), in throwaway containers with no network.
Seeded bans: two on `203.0.113.7` (one with an action's id in its reason, one without) and one on `203.0.113.0/24`.

## R1. What removing a ban really removes

| Command | Result |
|---|---|
| `cscli decisions delete --ip 203.0.113.7` | **all three bans**, the network's included |
| `cscli decisions delete --range 203.0.113.0/24` | the network's ban only |
| `cscli decisions delete --value 203.0.113.7` | both bans on the address |
| `cscli decisions delete --id N` | that ban only |
| `cscli decisions delete --ip … --origin crowdsec` | only the bans of that origin |

So today an agent that unblocks an address it banned also lifts a person's ban on the network. A person's `undo` of an
agent's ban, and `off --undo-all`, do the same.

- **Decision**: the executor removes bans by CrowdSec's id, never by address.
- **Rationale**: it is the only way to satisfy FR-008.
- **Alternatives considered**: remove by address and put the person's ban back (a gap without a ban, and a changed end);
  `--value` (still removes a hand-made ban on the same address).

## R2. Does the other ban stay in force in the firewall?

After removing one of two bans on the same address by id, CrowdSec's stream for the firewall bouncer did not list the address
as deleted, whether the shorter or the longer ban was removed.

- **Decision**: rely on CrowdSec; put nothing back.
- **Not measured**: the firewall's own rules. The lab check in [quickstart.md](quickstart.md) covers them.

## R3. How to list every ban that covers an address

- `cscli decisions list -o json` **hides duplicates**: with two bans on one address it showed one.
- `cscli alerts list --ip A --limit 0 -o json` showed all of them, networks included, for IPv4 and IPv6. An ended ban stays in
  the list with a duration of zero or less. No result is `[]` with exit code 0.
- With CrowdSec stopped, `cscli` retried for more than a minute; `timeout 5` stopped it with exit code 124.

- **Decision**: `alerts list`, with a 20-second limit. Any error, timeout or text that is not the expected JSON means "cannot be
  read", and a person decides (FR-004).
- **Alternatives considered**: `decisions list` (would miss the ban to protect); reading CrowdSec's database (private format).

## R4. How to tell who decided a ban

The executor already ends the reason of each ban it puts with the action's id. The reason is free text, so the id alone
proves nothing.

- **Decision**: a ban is an **agent's** only if all of this is true: its origin is `cscli`; it is on one address; its reason
  ends with an action's id; the executor's own record says that action was applied by an agent and never approved by a person,
  and is still in force; the ban ends when the record says, within two minutes. The last point catches a ban made by hand
  whose reason copies an action's id.
- A ban with origin `crowdsec`, `CAPI` or `lists` is **automatic**. Every other ban is a **person's**, including origins not
  known today, such as `console`.
- **Rationale**: nothing written by the web service takes part. Every doubt falls on the person's side.
- **Alternatives considered**: `decidedBy` in `actions.json` (the web service writes it); a new file of bans (a second truth
  that can differ from CrowdSec, and that bans put before the upgrade would not be in).

## R5. How a request starts to wait at the second check

- **Decision**: the executor appends an `awaiting-approval` event to its record. From then on the action is shown as decided by
  a person, and `approve` and `reject` accept it.
- **Rationale**: the state already exists for the web service, the page and A2A. Old records stay valid.
- **Alternatives considered**: refuse and let the agent ask again (it could be refused forever, because the web service cannot
  see hand-made bans).

## R6. What the web service can know

It is not privileged and cannot ask CrowdSec. It knows the bans put by actions, including networks.

- **Decision**: it judges on those. A hand-made ban is found by the executor, and the answer changes to "a person" everywhere
  through R5. The specification allows this within one minute of the check (FR-014).
- **Alternatives considered**: the executor publishes the list of hand-made bans (more privileged data exposed, and out of date
  by design).

## R7. The second unblock of the same address

A finished `unblock` counts as open forever, so a new request returns the old one and nothing happens (FR-013).

- **Decision**: a finished `unblock` is closed. A repeated `requestId` from the same key still returns its own action: that is
  what the id is for.

## R8. Automatic bans

Today an unblock also removes CrowdSec's own bans on the address, and the specification keeps that.

- **Decision**: once the executor may act, it also removes the automatic bans of the same value, by address **and** origin
  (`crowdsec`, `CAPI`, `lists`), so that no person's ban can match.

## R9. The attack test

The attack scenarios trigger detections, and this feature adds none: no new scenario is needed. The existing ones already make
both kinds of attacker: one with real connections (`ssh-fast`) and one seen only in packets (`port-scan`). What no test covers
is the path of a ban and its removal with a person in it.

- **Decision**: a new check, `make lab-check-bans`, on the lab only. It uses those two attackers and says how to read the result
  in the lab guides.
- **Alternatives considered**: extending `tests/smoke/a2a-suite.sh` (it runs from outside, against any server, and cannot
  approve as a person does).
