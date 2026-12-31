# Contract: publishing the MCP server from the install

## What a person gives

From the environment or the `--env-file` of `install.sh`:

| Variable | Meaning |
|---|---|
| `MCP_ALLOW` | Who may reach `/intrusion-mcp/` on port 443: IPv4 or IPv6 addresses or networks, separated by spaces or commas. `none` removes the site. Not given: the site stays as it is |
| `MCP_CERT`, `MCP_CERT_KEY` | The files of a certificate and its key, already on the machine, readable by root. Both or neither. Not given: the machine's self-signed certificate |

## What is refused, before anything changes

| Given | The install says | Exit |
|---|---|---|
| A value that is not an address or a network | which value, and an example | 2 |
| A network wider than /8 (IPv4) or /32 (IPv6), `0.0.0.0/0` and `::/0` included | which value, and the widest allowed | 2 |
| `MCP_ALLOW` with no value in it (only spaces or commas) | that at least one range is needed, or `none` | 2 |
| One of `MCP_CERT`, `MCP_CERT_KEY` without the other, or a file that is not there | which one | 2 |

## The site

One file, `intrusion-sentinel-mcp`, in nginx's `sites-available` (linked in `sites-enabled`) or in `conf.d`, as the
page's site. Its first line is `# Written by Intrusion Sentinel (mcp-site.sh). Changed by hand, it is overwritten.`

| Part | Value |
|---|---|
| Listens | 443 with TLS, IPv4 and IPv6 |
| Who | `allow` for each range, then `deny all`, in the `server` block |
| `/intrusion-mcp/` | to `http://127.0.0.1:8470/`, HTTP 1.1, no buffering, `X-Real-IP` set to the address nginx saw; the web firewall off for this path when nginx has the module |
| Every other path | 404, nginx's own short page without its version |
| Shown of nginx | nothing: `server_tokens off` |
| Idle connection | closed after 60 seconds |

The site never carries a key: the caller sends its own in `X-API-Key`, and the server checks it.

## What the install says

| Case | Line |
|---|---|
| Published | `MCP server: published on port 443 for <ranges>` |
| Another site listens on 443 | `MCP server: not published, another site already listens on port 443 (<file>): add the block below to it` and the block |
| nginx refuses the configuration | `MCP server: not published, nginx refused the site:` and nginx's last three lines; the site is removed |
| `MCP_ALLOW=none`, a site of ours is there | `MCP server: no longer published` |
| `MCP_ALLOW=none`, no site of ours | nothing |
| A file with the site's name that we did not write | `MCP server: not published, <file> was not written by the install` |

None of these stops the install: the rest of the machine is installed as before.

## `xrc-check`

One line when a site of ours exists: published and for which ranges; or nginx is not running; or the site's file is
there and not enabled. No line when the site was never asked for.

## As built

- **The site serves less than the contract above says, on purpose** (safety review). Not all of `/intrusion-mcp/`: only
  `/intrusion-mcp/mcp`, `/intrusion-mcp/api/`, `/intrusion-mcp/a2a` and `/intrusion-mcp/.well-known/agent-card.json`.
  The server's root would also have given the monitoring page's files and the routes that answer without a key, which
  FR-004 forbids. Every other path is refused with 403, not 404, so that a stranger and an allowed caller get the same
  answer there. The proxy lines are in the `server` block, and the site has its own access log.
- More reasons not to publish: a program that is not nginx holds port 443; the link in `sites-enabled` is not ours;
  nginx could not be installed; no certificate could be made. When nginx refuses a change to a site that was already
  published, the old site is put back.
- `MCP_ALLOW=none` reloads a running nginx at once, also with `--no-start`.
- A run that does not give `MCP_ALLOW`, on a machine where the site is published, says
  `MCP server: published on port 443 for <ranges> (kept)`.
- The certificate's two paths must be whole paths made of letters, digits and `. _ - /`.
- When neither a person's certificate nor the page's is there (an install with `--no-dashboard`), a self-signed one is
  made in `/etc/nginx/sentinel-mcp`.
