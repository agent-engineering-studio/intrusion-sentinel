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

## Stop it

```bash
make lab-down     # stops the lab, keeps its state
make lab-reset    # stops it and deletes everything
```

## More

The lab in detail, with every scenario and setting: [lab/README.md](../lab/README.md).
