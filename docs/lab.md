# The test lab

The lab lets you see Intrusion Sentinel at work, with real attacks, without touching any real server. It runs on your
laptop in Docker: a small test server with Intrusion Sentinel installed, and an attacker with real tools (nmap, SSH
password guessing, web exploits, Metasploit).

**The attacks stay inside the lab.** The attacker and the test server share private Docker networks with no way out,
and the attacks come from example addresses that do not exist on the internet. The rules are in
[RESPONSIBLE_USE.md](../RESPONSIBLE_USE.md).

## Start it

You need Docker Desktop with at least 8 GB of memory, `make` and `git`.

```bash
git clone https://github.com/agent-engineering-studio/intrusion-sentinel.git
cd intrusion-sentinel
make lab-up
```

The first start downloads and builds everything: it takes a while. At the end it prints a user and a password.

| Open | What you see |
|---|---|
| **http://localhost:8090** | The **attack console**: one button per attack, and a live feed of what the attacker does |
| **http://localhost:8089** | The test server's **monitoring page**: the map of the attacks, what to fix, the server's status. The other tabs ask for the user and password `make lab-up` printed |

## Try an attack

On the console, the attacks follow the steps of a real intrusion, from top to bottom:

1. **Reconnaissance** — a port scan, a search for weak pages. The firewall and nginx see them.
2. **Break-in** — password guessing on SSH: fail2ban bans the attacker after a few tries. Then a slow attacker that
   stays under the threshold and gets in: Intrusion Sentinel flags the login after the failures as **critical**.
3. **Inside** — what the intruder does after logging in: reads passwords, adds a key, starts a miner. Falco sees it.
4. **Attacks on the AI** — text written in the logs to trick the AI that reads them. Intrusion Sentinel flags it and
   the AI quotes it as evidence, without obeying it.

![The attack console during the full night: the attacks on the left, the live feed of the attacker on the right](images/attack-console.gif)

Press **The full night** to run them all in sequence (about four minutes), then look at the monitoring page or ask
Claude: *"What happened in the last hour?"*. To connect Claude to the lab, see
[Connect Claude](connect-claude.md#try-it-with-the-test-lab).

![The monitoring page after the full night: the counters, the map of the attacks and the attackers, most dangerous first](images/monitoring.jpg)

## Read how the defences did

The attacker writes down what it launched: the scenario, the addresses, the times, how many attacks. The test server reads that
list and compares it with its own logs. Connect an AI agent to the lab and ask: *"How did the server do in the last tests?"*. For
each attack it answers with one of these:

| Outcome | What it means | Who acts |
|---|---|---|
| `detected-and-blocked` | Seen, and stopped before it succeeded | Nobody |
| `detected-not-blocked` | Seen, not stopped | The administrator, if a block was expected: often there is a fix to propose |
| `missed-guardian-gap` | Not seen: a protection was missing, stopped or unreadable | The administrator |
| `missed-rule-gap` | Not seen, with every protection working | The toolkit's developers |
| `inconclusive` | The test proves nothing, for example because the address was already banned | Repeat the test |

- **Wait about 75 seconds** after an attack: the logs need that time.
- **Launch one attack at a time.** Two runs of the same attack together cannot be told apart, and an address banned by the
  first test makes the next one `inconclusive` until the ban ends (ten minutes for SSH).
- **To check a change**, run the attack, change the protection, run it again: the report says `improved`, `unchanged` or `worse`.
- The report is about the test server. It says nothing about yours: for that, ask for its own posture.

`make lab-check-report` checks the report itself in about five minutes. Details:
[lab/README.md](../lab/README.md#the-report-of-the-tests).

## Check who can remove a block

An AI agent may remove a block it decided itself, but not one a person decided. With the lab running, this checks it in about
a minute:

```bash
make lab-check-bans
```

It launches three attacks: password guessing on SSH, whose address an agent may block alone, then web exploits and a port scan
from the same provider, whose network only a person may block.
Then it plays both the agent and the person on the test server. Each line starts with `ok` or `FAIL`, and the last one says
`All checks passed.` It removes the blocks it put, also when a check fails. Details:
[lab/README.md](../lab/README.md#who-can-lift-a-ban-the-check).

## Stop it

```bash
make lab-down     # stops the lab, keeps its state
make lab-reset    # stops it and deletes everything
```

## More

The lab in detail, with every scenario and setting: [lab/README.md](../lab/README.md).
