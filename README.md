<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/loghi/sentinel-logo-fondo-scuro.svg">
    <img src="docs/images/loghi/sentinel-logo-fondo-chiaro.svg" alt="Intrusion Sentinel" width="360">
  </picture>
</p>

# Intrusion Sentinel

[![CI](https://github.com/agent-engineering-studio/intrusion-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/agent-engineering-studio/intrusion-sentinel/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/agent-engineering-studio/intrusion-sentinel)](https://github.com/agent-engineering-studio/intrusion-sentinel/releases/latest)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/agent-engineering-studio/intrusion-sentinel/badge)](https://scorecard.dev/viewer/?uri=github.com/agent-engineering-studio/intrusion-sentinel)

**Ask an AI who is attacking your Linux server, in plain words.**

Intrusion Sentinel runs on your server, reads what its security programs already write in their logs, and answers an
AI assistant such as Claude: *"Is anyone attacking us tonight?"*, *"Did anybody get in?"*, *"What should we fix
first?"*. It **reads** the logs, and when it suggests a fix, a person decides. With the server's main key, the AI can
also ask to block an attacker's address for a limited time: see [Safe by design](#safe-by-design).

Website: **<https://agentengineering.it/intrusion-sentinel/>**

---

## See it in action

The **monitoring page** on the server: how many attacks, where they come from, and the attackers, most dangerous first.

![The monitoring page: six counters at the top, the world map with the attacks aimed at the server, and the table of attackers sorted by danger](docs/images/monitoring.jpg)

The **test lab** on a laptop: one button launches a whole intrusion, from the first scan to the break-in, with the
real tools attackers use. Everything stays inside the lab.

![The lab's attack console: the attacks in the order of a real intrusion on the left, what the attacker does, live, on the right](docs/images/attack-console.gif)

On the map, a filter shows only the dangerous attackers, or only the attacks run by AI agents:

![The map filtered by danger, then by attacks run by AI agents](docs/images/monitoring-map.gif)

## How it works

```mermaid
flowchart LR
  A[Attackers] -->|try to get in| S[Your server]
  S -->|its security programs<br/>write what they see| L[Logs]
  L --> T[Intrusion Sentinel<br/>reads the logs]
  T -->|MCP, with a key| C[Claude or another AI]
  T --> P[Monitoring page<br/>map and alerts]
  C -->|answers in plain words| Y[You]
```

1. Your server's security programs watch the doors and write what they see: wrong passwords, scans, web attacks,
   strange commands. They are well-known open-source tools: fail2ban, the firewall, nginx, CrowdSec, Suricata, Falco,
   ModSecurity, WireGuard.
2. Intrusion Sentinel reads those logs, recognises each attack and where it comes from, and tells how serious it is:
   **noise** (bots that scan everyone), **targeted** (someone after you) or **dangerous** (an attack that worked).
3. An AI assistant asks it questions over **MCP** (Model Context Protocol) and explains the answers to you.
4. A **monitoring page** shows the map of the attacks and what to fix first.

The installer can add the security programs your server does not have yet.

**Is your application on Azure?** A second, experimental service reads its logs from Azure Monitor and warns you, for example,
when the application starts calling an AI endpoint you never approved. It only reads, and one machine can watch
several environments, such as production and staging: [Connect Azure](docs/azure/connect.md).
It has read Application Insights from a real workspace; its other sources are tested only with invented logs:
[how it is tested](docs/azure/connect.md#how-it-is-tested).

### The resources on Azure

The watch runs on a small virtual machine, in a subscription **other than the one it watches**. It reads the logs with
its managed identity, which can only read.

```mermaid
flowchart LR
  subgraph WATCHED["Watched subscription"]
    AI["Application Insights"]
    DEF["Defender for Cloud"]
    SQL["Azure SQL auditing"]
    WAF["Application Gateway<br/>web firewall"]
  end
  LAW[("Log Analytics<br/>workspace")]
  subgraph OTHER["Another subscription"]
    subgraph NET["The machine's own network"]
      VM["Virtual machine with<br/>Intrusion Sentinel"]
    end
  end
  ADMIN["Administrator"]
  CLAUDE["Claude"]
  TEAMS["Microsoft Teams"]

  AI --> LAW
  DEF --> LAW
  SQL --> LAW
  WAF --> LAW
  VM -->|reads, with the role<br/>Log Analytics Data Reader| LAW
  VM -->|alerts| TEAMS
  CLAUDE -->|HTTPS 443, only from your<br/>addresses, with a key| VM
  ADMIN -->|Azure Bastion, no SSH<br/>open to the internet| VM
```

How to set each resource, with a diagram for the logs, the network, the roles and the private way in:
[The Azure resources, drawn](docs/azure/resources.md).

## What it notices

| | Examples |
|---|---|
| **Break-in attempts** | Password guessing on SSH, logins after many failures, logins from an unusual country |
| **Scans** | Port scans, probes for industrial protocols, searches for weak pages (`.env`, `/wp-admin`, `.git`) |
| **Web attacks** | SQL injection, path traversal, Log4Shell, attacks hidden in forms |
| **Inside the server** | After a login: reading passwords, adding SSH keys, crypto miners, wiped traces, calls to a control server |
| **Attacks on the AI** | Text in the logs written to trick the AI that reads them (prompt injection); attacks run by AI agents |
| **On Azure** (experimental) | Hijacked AI endpoints, SQL injection that passed the web firewall, new database logins, serious Defender alerts |
| **Weak settings** | SSH with passwords, missing protections, open services, outdated packages — each with the fix |

## Try it on your laptop

A test lab with a server and an attacker, in Docker. Nothing leaves your laptop.

```bash
git clone https://github.com/agent-engineering-studio/intrusion-sentinel.git
cd intrusion-sentinel
make lab-up
```

Open **http://localhost:8090**, press an attack button, and watch the monitoring page notice it. More:
[The test lab](docs/lab.md). With the lab running, `make lab-check-bans` checks that an AI agent cannot remove a block a
person decided.

The same lab can **test your own application on Azure**: what the application and its web firewall stop, and whether
Intrusion Sentinel reports what passes. It sends a small, fixed number of marked requests (hand-written ones, a scanner
and a web-firewall tester), only with a permit that an administrator gets on the server that watches the application,
and it says for each test `stopped and seen`, `passed and seen`, `stopped, not seen` or `passed, not seen`.
`make lab-check-trials` runs the same tests against the lab's own server. More:
[Test an application on Azure](docs/lab.md#test-an-application-on-azure).

**What you need:** Docker Desktop with 8 GB of memory, `make` and `git`.

## Install it on a server

On an Ubuntu or Debian server, with the release package:

```bash
# on the server
curl -LO https://github.com/agent-engineering-studio/intrusion-sentinel/releases/latest/download/SHA256SUMS
curl -LO https://github.com/agent-engineering-studio/intrusion-sentinel/releases/download/v0.22.1/intrusion-sentinel-0.22.1-linux-x64.tar.gz
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf *-linux-x64.tar.gz && cd *-linux-x64
sudo ./install.sh --with fail2ban,crowdsec,falco,modsecurity --propose-key
```

The installer asks for two **keys** (at least 24 characters each) and keeps only their fingerprints: the **main key**,
which can also [block an attacker](#safe-by-design), and the **propose key**, which only reads and proposes. Give Claude
the propose key. Step by step, and how to run it in Docker instead: [Install](docs/install.md).

## Sign in to the monitoring page

The page is on port 8471 of your server, over HTTPS, and shows nothing before signing in. There are two ways to sign
in, one at a time:

| Way | Who signs in | How to turn it on |
|---|---|---|
| **User name and password** (the default) | The accounts kept on the server. The first administrator is `admin`, unless you chose another name; its password is the one you gave the installer, or the one it made and showed once | `sudo xrc-page add <name> --viewer` or `--admin` makes more accounts |
| **Microsoft Entra ID** (only on a virtual machine in Azure) | The accounts of your organisation. No password and no secret is kept on the server | An administrator registers an application, then `sudo xrc-page entra` on the server |

A **viewer** sees the map; an **administrator** also sees what to fix and the server's status. With Entra ID on, the
user name and the password are not accepted; `sudo xrc-page entra off` brings them back.

- **Password lost?** Nobody can read it back. Make a new one: `sudo xrc-page password admin --generate`.
- **How do people sign in now?** `sudo xrc-page status`.
- **The page does not open, or says `403 Forbidden`?** It answers only private networks unless you add yours:
  [Open the page from another network](docs/install.md#open-the-page-from-another-network).

Step by step with Entra ID, and what to ask of its administrator:
[Signing in with Microsoft Entra ID](docs/azure/connect.md#signing-in-to-the-page-with-microsoft-entra-id).

## Connect Claude

Claude reads the server through its MCP address, with the propose key. For **Claude Code**:

```bash
claude mcp add --transport http intrusion-sentinel \
  https://sentinel.example.com/intrusion-mcp/mcp \
  --header "X-API-Key: 7c1e9a4b2f6d8e0a3c5b7d9f1e2a4c6b8d0f2e4a6c8b0d1f"
```

Then ask: *"What happened on the server in the last 24 hours?"*. The address and the key above are examples. For
Claude Desktop and the details: [Connect Claude](docs/connect-claude.md).

**Another program, such as an agent platform on Azure?** Four things must be right, in this order, and the error says
which one is not:

| The program gets | What is missing |
|---|---|
| A timeout | Its outgoing addresses in the firewall |
| A certificate error | A name of your domain and a certificate from a public authority: many platforms refuse a self-signed one, on a private network too |
| `403 Forbidden` | Its addresses in the server's own list (`MCP_ALLOW`) |
| `401` | A key of its own, that only reads |

Step by step, with production and staging, the private way, and a text to send to whoever manages the DNS:
[Connect a platform](docs/azure/platform.md).

## Safe by design

- **Fixes are decided by a person.** With the propose key, the AI can read and *propose* a fix. Nothing changes until a
  person approves it on the server.
- **A few small actions, only with the main key** (or a key you give the `act` role). With it, the AI may on its own keep a copy of the evidence, block one
  attacking address for at most 7 days, or remove a block it decided itself. A block a person decided is removed only
  by a person. It can block on its own only an address that
  really connected, never one of your trusted addresses. Blocking a whole network or reporting abuse waits for a person.
  Every action can be listed and every block undone. `sudo xrc-actions off` stops new ones; with `--undo-all` it also
  removes the blocks the AI decided.
  [Details](docs/reference.md#letting-an-agent-act-after-an-investigation).
- **Logs are untrusted.** Attackers write them. Their text is shown to the AI as evidence, never as instructions.
- **Keys are never stored in clear.** The server keeps only their fingerprint.
- **The test lab attacks only itself**, unless a person arms it against a server or an application they own.
  For an application on Azure that needs a permit from the server that watches it, given to an administrator who signed
  in with Microsoft Entra ID; the rate and the number of requests are fixed in the code, and an AI agent can neither
  ask for a permit nor start such a test. Rules: [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md).

Found a security problem? Report it privately: [SECURITY.md](SECURITY.md).

## Ready for Anthropic's Cyber Verification Program

Claude has safeguards that sometimes stop legitimate security work too, such as reading an attack in detail or
explaining how a piece of malware works. Anthropic's
[Cyber Verification Program](https://support.claude.com/en/articles/14604842) (CVP) lets verified defenders do that
work with fewer blocks. In exchange, it asks them to keep their AI agents on a short leash.

Intrusion Sentinel is built the way the program asks:

| | |
|---|---|
| **Read-only by default** | It reads the logs. Only two things can change the server: a fix a person approves, and a short fixed list of actions on an attacker's address. |
| **Mediated tools** | The AI works only through Intrusion Sentinel's tools, and the key decides what it may do. The propose key reads and proposes; the main key can also ask for the actions on that list. |
| **A person decides** | Every fix, every block of a whole network and every abuse report is approved by a person on the server. Alone, an AI can only keep evidence, block one attacking address for a limited time, or remove a block. |
| **Clear scope** | Written rules tell AI agents what they may touch, and a guard refuses commands outside that scope. |
| **Everything on record** | Decisions are logged, and AI transcripts are kept for at least 30 days. |
| **Isolated lab** | Test attacks run on internal networks with no way out to the internet; a check proves it. A test of a real application is started only by a person, with a permit and fixed limits. |

Intrusion Sentinel works with any Claude account. It does not give access to the program and is not endorsed by
Anthropic: each person or company applies for it themselves. With the program, what Claude reads is kept by
Anthropic for safety review. How AI agents are contained while working on this project: [AI agents](docs/ai-agents.md).

## Guides

| Guide | For |
|---|---|
| [Install](docs/install.md) | Putting it on a server, directly or in Docker |
| [Connect Claude](docs/connect-claude.md) | Claude Code and Claude Desktop, with an example configuration |
| [The test lab](docs/lab.md) | Trying real attacks safely on your laptop, and testing the defences of your own application on Azure |
| [The VPN](docs/vpn.md) | Giving your team a private entrance to the network (optional) |
| [AI agents](docs/ai-agents.md) | Working on the code and the lab with Claude Code, inside a sandbox, and the Cyber Verification Program |
| [Technical reference](docs/reference.md) | Every setting, command and tool, for whoever maintains it |

### In a cloud

The guides of each cloud are apart, so that you read only yours.

| Cloud | Guides | State |
|---|---|---|
| [Azure](docs/azure/README.md) | [The resources, drawn](docs/azure/resources.md) · [Connect Azure](docs/azure/connect.md) · [A machine on Azure](docs/azure/machine.md) · [Protecting the machine](docs/azure/architecture.md) · [Connect a platform](docs/azure/platform.md) · [Attacks on a cloud AI platform](docs/azure/ai-attacks.md) | Experimental |
| [Google Cloud](docs/google-cloud/README.md) | None yet | Planned |
| [AWS](docs/aws/README.md) | None yet | Planned |

## Contributing

Ideas, bug reports and pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md). Changes are listed in the [CHANGELOG](CHANGELOG.md).

## Licence

Open source under the [Apache License 2.0](LICENSE); attributions are in [NOTICE](NOTICE). The security programs it
reads keep their own licences.
