# Connect Claude

Intrusion Sentinel is an **MCP server**: Claude connects to it and can then answer questions about your server's
security. This page shows how, for **Claude Code** and **Claude Desktop**.

All the values below are **examples**. Replace them with yours:

| Example | What it is |
|---|---|
| `https://sentinel.example.com/intrusion-mcp/mcp` | Your server's MCP address (see [Install](install.md), step 3) |
| `7c1e9a4b2f6d8e0a3c5b7d9f1e2a4c6b8d0f2e4a6c8b0d1f` | A key for Claude (see below). Never share the real one |

## 1. Choose the key

There are two keys for an AI:

| Key | Claude can | Made with |
|---|---|---|
| **Main key** | read everything, and **act** on an attacker's address: on its own it can keep evidence, block one address for at most 7 days or remove a block it decided itself; a person approves the rest, and removing a block a person decided | `install.sh` asks for it at install |
| **Propose key** | read, and also **propose** a fix (a person still decides on the server) | `sudo ./install.sh --with … --propose-key` |

For Claude choose the **propose key**: it lets Claude prepare a fix you can approve, and it cannot block anything. Make it
with `openssl rand -hex 24` and keep it in your password manager.

Give Claude the main key only if you want it to act without waiting for you. See
[what an agent may do](reference.md#letting-an-agent-act-after-an-investigation). On the server, `sudo xrc-actions off`
stops new actions; add `--undo-all` to also remove the blocks the AI decided.

## 2. Let your computer in

Claude Code and Claude Desktop call the server **from your computer**. In the nginx block of the server (see
[Install](install.md), step 3) add your computer's public address, or your VPN's network:

```nginx
allow 198.51.100.25;     # example: your office or home public address
```

## 3a. Claude Code

One command, in the terminal:

```bash
claude mcp add --transport http intrusion-sentinel \
  https://sentinel.example.com/intrusion-mcp/mcp \
  --header "X-API-Key: 7c1e9a4b2f6d8e0a3c5b7d9f1e2a4c6b8d0f2e4a6c8b0d1f"
```

Check it with `claude mcp list`: `intrusion-sentinel` must say *connected*.

To share the configuration with your team without sharing the key, put it in the project's `.mcp.json` and read the
key from an environment variable:

```json
{
  "mcpServers": {
    "intrusion-sentinel": {
      "type": "http",
      "url": "https://sentinel.example.com/intrusion-mcp/mcp",
      "headers": { "X-API-Key": "${INTRUSION_SENTINEL_KEY}" }
    }
  }
}
```

Each person sets `INTRUSION_SENTINEL_KEY` on their own computer.

## 3b. Claude Desktop

Claude Desktop reaches the server through a small bridge, `mcp-remote`, which adds the key to every call. It needs
[Node.js](https://nodejs.org) on your computer.

Open **Settings › Developer › Edit Config** and add:

```json
{
  "mcpServers": {
    "intrusion-sentinel": {
      "command": "npx",
      "args": [
        "-y", "mcp-remote",
        "https://sentinel.example.com/intrusion-mcp/mcp",
        "--header", "X-API-Key:${INTRUSION_SENTINEL_KEY}"
      ],
      "env": { "INTRUSION_SENTINEL_KEY": "7c1e9a4b2f6d8e0a3c5b7d9f1e2a4c6b8d0f2e4a6c8b0d1f" }
    }
  }
}
```

Write `X-API-Key:${…}` with **no space** after the colon. Then restart Claude Desktop.

Do not add it from **Settings › Connectors**: those connectors call from the cloud, cannot send the key, and the
server refuses them.

## 4. Ask

Some questions to start with:

- *"What happened on the server in the last 24 hours?"*
- *"Did anybody manage to log in?"*
- *"Which attacks are targeted at us, and which are just noise?"*
- *"What should we fix first? Propose the fixes you can."*

When Claude proposes a fix, it tells you the command to run on the server. **Nothing changes** until a person runs it.
A fix that could lock you out (for example turning off SSH passwords) stays on trial for 10 minutes: if you do not
confirm it with `sudo xrc-remediate confirm <id>`, it is undone by itself.

```bash
sudo xrc-remediate status            # the proposed fixes, with what each one does
sudo xrc-remediate approve <id>      # apply one (it asks first)
sudo xrc-remediate reject <id>       # or say no
```

**What Claude sees is personal data.** The answers contain the logs' addresses, user names and times: the attackers',
but also your colleagues'. They go to the AI's provider, which keeps them as its terms say; with some plans (for
example Anthropic's Cyber Verification Program) zero data retention is not available. Connect only servers whose
logs you may share, and tell the people whose activity is logged, as your privacy rules require.

## Try it with the test lab

The [test lab](lab.md) makes a propose key by itself (`LAB_PROPOSE_KEY` in `lab/.env`) and shows it on the lab's
monitoring page, next to the lab's temporary public address (`https://<id>-8091.<region>.devtunnels.ms/mcp`). Use
those two in the configuration above.

## When it does not connect

| What you see | What to do |
|---|---|
| Timeout | Use the `https://` address through nginx, not port 8470: that one answers only inside the server |
| 403 | Your computer's address is not in the nginx `allow` lines |
| 401 | The key is missing or wrong |
| 404 | The nginx block for `/intrusion-mcp/` is missing |

## The tools Claude gets

Claude sees about twenty tools; the main ones:

| Tool | Answers |
|---|---|
| `intrusion_summary` | The whole period at a glance: totals, countries, top attackers |
| `intrusion_attempts` | Each attacking address, the dangerous ones first, with an explanation |
| `intrusion_suspicious_logins` | Logins after many failures, or from an unusual country |
| `intrusion_host_activity` | What happened inside the server after a login |
| `intrusion_posture` | What to fix, most urgent first, with the command |
| `intrusion_propose_fix` | Proposes a fix (propose key only) |

The full list is in the [technical reference](reference.md#tools).
