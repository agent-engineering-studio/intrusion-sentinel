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
| **http://localhost:8089** | The test server's **monitoring page**: the map of the attacks, what to fix, the server's status. It asks to sign in first, with the user and password `make lab-up` printed (the page's administrator) |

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

## Test an application on Azure

The lab can also test the defences of **an application of yours on Azure that a server watches**: what the application
and its web firewall stop, and whether the watch of Azure reports what passes. Read
[RESPONSIBLE_USE.md](../RESPONSIBLE_USE.md) first: this sends real requests to a real application. An AI agent never
starts one of these tests outside `lab-01`.

```bash
make lab-check-trials   # the tests, then the five scenarios against lab-01: no permit needed
```

### What a person sets, once

1. **On the server that watches the application**: the application's exact host name in `Trials:Targets` (with
   `Production` set to `true` for the production one), and the page's
   [sign-in with Microsoft Entra ID](azure/connect.md#signing-in-to-the-page-with-microsoft-entra-id). The nginx location of
   the API must pass the caller's address (`proxy_set_header X-Real-IP $remote_addr;`).
2. **In `lab/.env`**: the same host in `TRIAL_TARGETS`, `TRIAL_SERVER` (the watching server's API address, HTTPS) and
   `TRIAL_SERVER_KEY` (a key of that server that only reads). Optional: `TRIAL_WATCH_API` and `TRIAL_WATCH_KEY` when the
   watch of Azure answers at another address, and `TRIAL_PROTECTED_PATHS`, up to 20 addresses of the application that
   ask who is calling.

### A test

1. An administrator signs in to the watching server's page and asks for a **permit** for the application: at most 60
   minutes, or 30 for production and only inside the window that was agreed, with where the written authorisation is
   kept. The server asks Azure again for the role and writes who asked, for what and until when. One permit at a time is
   live for an application; *Ritira i permessi in corso* ends the live ones.
2. The administrator copies the permit's code into the console's box *Prove di un'applicazione su Azure* and presses
   *Arma con il permesso*. The console asks the server whether the code holds: before arming, before every test and
   every minute of a running one. No answer is a no.
3. Each button starts one fixed scenario. *Ferma la prova* stops it at once.

| Scenario | What it sends | Expected signal of the watch |
|---|---|---|
| Requests refused on several addresses | 30 requests without a sign-in to protected addresses | `exploring-requests` |
| SQL injection in the address | 6 forms the product's own rule looks for; none waits, changes or runs anything | `request-sql-injection` |
| SQL injection for the web firewall | 8 requests with those forms, in the address and in a form | `waf-sql-injection` |
| Scanner | Nuclei, only the checks listed in `lab/attacker/checks/` | none: it says what it found |
| Web-firewall tester | GoTestWAF, only the families listed there | none: it says what passed, by family |

### The limits

They are in the code, not in a setting: **10 requests a second and 2000 for a test on staging, 2 and 300 on
production**, one test at a time, one host. Every request carries the header `X-Intrusion-Sentinel-Trial` and the client
name `intrusion-sentinel-lab-trial`, so the application's owner tells it from a stranger's; the watch does not read the
mark. A test ends by itself when the application stops answering or the permit ends.

The scanner and the tester are in the lab's image at fixed versions, checked by SHA-256 when the image is built, and
only with the checks the repository lists: none that loads a server, changes or deletes data, runs a command, guesses
accounts or names another machine. They never learn the application's address: they are aimed at a forwarder inside the
lab that counts and spaces their requests, and they can reach nothing else.

### What it tells you

For each expected signal, after waiting up to 20 minutes for Azure's logs:

| Outcome | Meaning |
|---|---|
| `stopped and seen` | every request was refused, and the watch reported it |
| `passed and seen` | at least one request was answered, and the watch reported it |
| `stopped, not seen` | every request was refused, and the watch said nothing |
| `passed, not seen` | at least one request was answered and the watch said nothing: the first thing to fix |
| `not judged` | no verdict, with the reason (a source of Azure is missing, the logs are late, the lab's address was already banned, …) |

The console shows a report for the application: what passed and was not seen first, then what changed since the test
before, so a fix that worked shows. Each test is one line of facts (counts, families, paths without their query), never
a payload or the text of an answer. Every setting and route:
[the reference](reference.md#trials-of-an-application-on-azure).

## More

The lab in detail, with every scenario and setting: [lab/README.md](../lab/README.md).
