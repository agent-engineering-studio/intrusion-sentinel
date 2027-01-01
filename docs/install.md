# Install

Intrusion Sentinel goes on the Linux server you want to protect. There are two ways: **directly** on the server
(recommended), or **in Docker** on it. Both install the same program and the same security tools.

In the examples the server is called `sentinel.example.com`: use your own name.

## What you need

- A server with **Ubuntu 22.04 or later**, or Debian, and a user with `sudo`.
- About **1 GB of free memory**, or 2.5 GB if you add Suricata (it watches the network traffic).
- **nginx with HTTPS** if an AI outside the server must reach it (Claude Desktop or Claude Code on your computer).
- Two **keys** of at least 24 characters: the **main key**, and the **propose key** for Claude. The main key can also block
  an attacker's address; the propose key only reads and proposes ([which key to choose](connect-claude.md#1-choose-the-key)).
  Make each one with:

  ```bash
  openssl rand -hex 24
  ```

  Keep them in your password manager: the server will keep only their fingerprints, never the keys themselves.

## Directly on the server

**1. Download the package** for your server's processor: `linux-x64` for most servers, `linux-arm64` for ARM
(AWS Graviton, Raspberry Pi 64-bit). Check with `uname -m`: `x86_64` is x64, `aarch64` is arm64.

```bash
curl -LO https://github.com/agent-engineering-studio/intrusion-sentinel/releases/latest/download/SHA256SUMS
curl -LO https://github.com/agent-engineering-studio/intrusion-sentinel/releases/download/v0.22.1/intrusion-sentinel-0.22.1-linux-x64.tar.gz
sha256sum -c SHA256SUMS --ignore-missing      # must say OK
tar -xzf *-linux-x64.tar.gz && cd *-linux-x64
```

**2. Install it.** One command puts the toolkit and its security tools on the server:

```bash
sudo ./install.sh --propose-key
```

These six are installed on every machine, and only **watch**: none of them blocks anything fail2ban would not, and the
firewall is never switched on for you.

| Tool | What it watches | What it needs |
|---|---|---|
| `fail2ban` | Password guessing (SSH, web logins): bans the address after a few tries | — |
| `crowdsec` | Known attackers, shared by a large community. Talks to CrowdSec's own service | — |
| `suricata` | The network traffic. Downloads its rules every night | 6 GB of memory |
| `falco` | What happens **inside** the server after someone logs in | A kernel from 5.8 on |
| `modsecurity` | Attacks hidden in web requests (detection only, it does not block) | nginx |
| `audit` | The server itself: accounts, SSH keys, what starts by itself | — |

- **A tool the server cannot hold is left out and said**, for example Suricata on a 4 GB machine. Nothing fails. To
  install it all the same: `sudo ./install.sh --with suricata`.
- **To leave one out:** `sudo ./install.sh --without suricata`. The choice is remembered. Nothing is removed.
- **If one fails to install or to start**, the others and the toolkit are installed anyway, the install says which
  one, and ends with code 3. Run it again once the cause is fixed.
- **A tool you already run yourself is left as it is**: the install says "already there, and not set up by this
  toolkit". To let the toolkit set it up: `sudo ./install.sh --with <tool>`.

These are added only when you ask, with `--with`:

| Tool | What it is |
|---|---|
| `wireguard` | A private entrance for your team: see [The VPN](vpn.md) |
| `decoys` | Traps: fake secrets nobody should open. Needs `falco`. See [below](#traps-optional) |

The installer asks for the two **keys**, the main one first, starts the service and prints two things to keep:

- the **user and password of the monitoring page** (shown only once);
- an **nginx block** to publish the address the AI will use.

**3. Publish the AI's address.** If the server has **no web site of its own**, the installer does it for you: name the
addresses that may call (your office, your VPN, the computer where Claude runs), never the whole internet.

```bash
sudo MCP_ALLOW="203.0.113.10" ./install.sh
```

It serves only what the AI calls under `/intrusion-mcp/` on port 443 (not the monitoring page), with the server's own
self-signed certificate unless you name one (`MCP_CERT`, `MCP_CERT_KEY`). `MCP_ALLOW=none` takes it away. On a machine
that [watches Azure](azure/connect.md#8-connect-claude), each watch that is switched on is published too, on its own
path and with its own key.

If the server **already has a site** on port 443, the installer publishes nothing and prints a block instead. Add it
to your site in nginx, with the addresses that may call:

```nginx
location /intrusion-mcp/ {
    allow 203.0.113.10;        # example: your office's public address
    deny  all;
    proxy_pass http://127.0.0.1:8470/;
    proxy_set_header X-Real-IP $remote_addr;   # the caller's own address, for the permit of a trial
    proxy_http_version 1.1;
    proxy_buffering off;
}
```

Reload nginx (`sudo nginx -t && sudo systemctl reload nginx`). The AI now reaches the server at
`https://sentinel.example.com/intrusion-mcp/mcp`.

**4. Check it.**

```bash
curl -s http://127.0.0.1:8470/healthz                                   # on the server: "status":"ok"
curl -s -H "X-API-Key: <your key>" https://sentinel.example.com/intrusion-mcp/api/status
```

**5. Open the monitoring page** at `https://sentinel.example.com:8471` from your office network. Nothing is shown
before signing in: sign in with the user and password the installer printed, which is the page's first administrator.
It has three tabs: the **map** of the attacks, **what to fix**, and the **server's status**. For people who must see
the map only, make a viewer: `sudo xrc-page add <name> --viewer`. On a virtual machine in Azure people can sign in
with Microsoft Entra ID instead: see [Azure](azure/connect.md#signing-in-to-the-page-with-microsoft-entra-id).

**Upgrading from a version where the map was open?** The map now asks to sign in, and `install.sh` says so
(`CHANGED: the map of the monitoring page is no longer open`). The account the page had is an administrator with the
same password; a screen on a wall or an embedded page shows the sign-in until a person signs in on it.

### Open the page from another network

The page answers only the server itself and private networks. To open it from a fixed public address, such as your
office's, **two** locks must let that address in:

1. **The firewall in front of the server**, if there is one (in Azure, the network security group): a rule for
   incoming TCP, destination port `8471`, from your address only. Leave the **source** port at `*`: the browser picks
   a different one each time.
2. **The page's own list**, in nginx: run the installer again, from the folder of its package, with every address or
   network that may open the page. This list takes the place of the default one: add your private networks (office,
   VPN) if people use the page from there. Give it once: it is kept in
   `/etc/intrusion-sentinel/page-network.env`, and later updates read it from there and say who may open the page:

   ```bash
   sudo DASHBOARD_ALLOW="127.0.0.1 ::1 203.0.113.10" ./install.sh
   ```

   Add the options you installed with, such as `--with`, if you used any.

   To add or remove an address later, edit that file (`sudo nano /etc/intrusion-sentinel/page-network.env`) and run
   `sudo ./install.sh` again. `DASHBOARD_ALLOW` on the command line replaces the whole list; `DASHBOARD_ALLOW=default`
   goes back to this machine and the private networks. Taking the variable away does not take an address away, and an
   empty list counts as not given: write who may stay. Keep one `DASHBOARD_ALLOW` line, with all the addresses.

| What the browser says | Which lock is closed |
|---|---|
| Nothing, then a timeout | The firewall |
| `403 Forbidden` | The page's own list. The address it saw is at the start of the last lines of `/var/log/nginx/sentinel-dashboard.log` |
| A warning about the certificate | None: the server made its own certificate. For everyday use give it a name and a certificate that browsers accept |

Never open the page to the whole internet with only a password in front of it. On Azure, see
[the safer ways in](azure/architecture.md#the-page-from-outside-the-office).

Then [connect Claude](connect-claude.md).

## In Docker

Useful on a small VPS or a mini PC where you prefer to keep everything in one container. The container works on the
server's own network, so nothing else may use ports 80, 443, 8470 and 8471.

```bash
git clone https://github.com/agent-engineering-studio/intrusion-sentinel.git
cd intrusion-sentinel
cp deploy/docker/server.env.example deploy/docker/server.env
nano deploy/docker/server.env            # the main key in INTRUSION_MCP_API_KEY=, the propose key in INTRUSION_MCP_PROPOSE_KEY=
docker compose -f deploy/docker/compose.yml up -d --build
```

The first start takes a few minutes. Then:

```bash
docker compose -f deploy/docker/compose.yml logs server | grep -A1 "Monitoring page"   # page user and password
curl -s http://127.0.0.1:8470/healthz                                                    # "status":"ok"
```

After the first start, remove the keys from `server.env`: the container has stored their fingerprints.

## Useful settings

You can pass them to the installer, for example `sudo PUBLIC_URL=… ./install.sh --with …`, or write them all in a
file (copy `install.env.example`) and use `sudo ./install.sh --env-file /root/sentinel.env`.

| Setting | What it does |
|---|---|
| `PUBLIC_URL` | The address the AI uses, for example `https://sentinel.example.com/intrusion-mcp`. Shown on the page and to the AI |
| `TRUSTED_SOURCES` | Your own addresses (office, VPN): never counted as attackers |
| `MCP_ALLOW` | Who may call the AI's address, when the installer publishes it (see step 3) |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | Alerts on your phone when something serious happens |
| `SITE_TITLE`, `SITE_LOGO` | The title and logo of the monitoring page |

All the settings are in the [technical reference](reference.md#every-setting-explained).

## Traps (optional)

`--with falco,decoys` puts up to three files that look like forgotten passwords on the server, and hold none. Whoever opens one
is looking around: you get a critical alert at once. It also watches for web pages that do not exist and that nobody links.

- **Your backup reads every file.** restic and borg are already allowed. For any other program give its full path, or you will
  get a false alarm at every backup: `sudo DECOY_READERS=/opt/mybackup/agent ./install.sh --with falco,decoys`.
- **Your files are safe.** The installer never touches a file that is already there.
- **See or remove them:** `sudo xrc-decoys status`, `sudo xrc-decoys remove`.

## Updating and removing

- **Update:** download the new package and run `sudo ./install.sh` again, with the same `--with` if you used one.
  Your key, your settings and your approved fixes are kept, and so are the tools you left out. On a server installed
  with version 0.18 or earlier, the update **adds the tools of the default set that are missing**: it lists them
  before it changes anything.
- **Change the key:** `sudo ./install.sh --new-key`.
- **Something does not work:** see [When something does not work](reference.md#when-something-does-not-work).
