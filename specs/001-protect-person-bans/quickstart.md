# Quickstart: how to check the feature

## Automated tests

```bash
dotnet test IntrusionSentinel.slnx
```

All pass, the existing ones included. CrowdSec's answers in the tests are the ones recorded for [research.md](research.md).

## In the lab

Prerequisites: Docker, and the lab running with the new code (`make lab-up`). The check touches `lab-01` only.

```bash
make lab-check-bans
```

It launches the scenarios `ssh-fast` (an agent may ban its address), `web-exploit` and `port-scan` (one hosting provider: a
person decides the ban of its network), then checks:

| # | Steps | Expected |
|---|---|---|
| 1 | an agent bans the SSH attacker, then asks to unblock it | removed within a minute, no person |
| 2 | it bans and unblocks the same address again | a new request, applied |
| 3 | an agent asks to ban the web attacker's network, a person approves; the agent asks to unblock one address in it | waits; the ban is still active |
| 4 | a person rejects; the agent asks again and a person approves | first the ban stays, then it is removed |
| 5 | an agent bans the SSH attacker, a person bans its network (a /27) by hand; the agent asks to unblock | the request starts to wait within a minute; both bans are active |
| 6 | a person undoes the agent's ban | the network's ban is still active, in CrowdSec and in the firewall if the bouncer is on |
| 7 | CrowdSec is stopped, then the agent asks to unblock its own ban | waits, nothing removed |

At the end, even after a failure, it removes the bans it put, by id, and starts CrowdSec again. It prints the result of each step
and exits with an error if one fails.

## Upgrade

The automated tests cover it with the files of version 0.9.5 (T032). By hand, on a server of your own:

1. With the previous version, let an agent ban one address and approve a ban for another.
2. Upgrade with `install.sh`, with no new option.
3. Both bans keep their end. An unblock of the first is applied; an unblock of the second waits.
