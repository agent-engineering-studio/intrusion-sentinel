# Quickstart: how to check the feature

## Automated tests

```bash
dotnet test IntrusionSentinel.slnx
python3 -m unittest discover -s lab/attacker -p 'test_*.py'
```

They cover every row of the outcome table in [data-model.md](data-model.md), records with inserted text (SC-007), the tool's absence
without the marker (SC-006), and the comparison.

## In the lab

Prerequisites: Docker, and the lab running with the new code (`make lab-up`). The check touches `lab-01` only.

```bash
make lab-check-report
```

| # | Steps | Expected |
|---|---|---|
| 1 | `ssh-fast` | `detected-and-blocked` by fail2ban |
| 2 | `web-exploit` with the web firewall in detection | `detected-not-blocked`, finding `waf-detection-only`, fix `waf-enable-blocking` |
| 3 | `ssh-fast` again at once | `inconclusive`, `already-banned` |
| 4 | Falco stopped, then `inside` | `missed-guardian-gap`, falco `stopped` |
| 5 | Falco started, then the report again | the outcome of step 4 is unchanged |
| 6 | `vpn-wrong-key` | "nothing to detect", no unexpected signal |
| 7 | writing to the record from `lab-01` | refused |

Every run must be judged within two minutes. At the end, also after a failure, the check starts Falco again. It exits with an error if a
step fails.

## By hand

1. Connect an agent with the propose key and ask how the server did in the last tests: it names the gaps and who should act.
2. Approve `waf-enable-blocking` with `sudo xrc-remediate`, confirm it, and repeat `web-exploit`: the change is `improved`.
3. Approve `ssh-disable-password-auth`, and repeat `intrusion`: `attack-did-not-take-place`, and `improved`.
4. Run each scenario once, and compare with [expectations.md](contracts/expectations.md) before delivery.
