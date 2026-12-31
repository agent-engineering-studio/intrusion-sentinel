# Contract: the watches of Azure in the published site

It adds to [the contract of specification 011](../../011-private-way-in/contracts/install.md). What a person gives does
not change: `MCP_ALLOW`, and optionally `MCP_CERT` and `MCP_CERT_KEY`.

## Which watches are published

| Watch | Published when | Path | Goes to |
|---|---|---|---|
| The first | `/etc/intrusion-sentinel/azure.env` exists and `intrusion-sentinel-azure` is enabled | `/azure-mcp/` | `127.0.0.1:8472` |
| Named `<name>` | `/etc/intrusion-sentinel/azure.d/<name>.env` exists, `intrusion-sentinel-azure@<name>` is enabled, and the name and the port pass the checks below | `/azure-mcp-<name>/` | the port of its file |

## What is checked, and left out when it fails

| Found | The install says (to the error output) |
|---|---|
| A name that is not `^[a-z0-9]{1,20}$` | `Azure watch: a file in <folder> is not published, its name must be lower-case letters and digits` (the name itself is never printed) |
| No single line `Urls=http://127.0.0.1:<port>`, or one more line that gives an address or a mode | `Azure watch <name>: not published, its file must have one line Urls=http://127.0.0.1:<port> and no other that gives an address or a mode` |
| A port under 1024, over 65535, or 8470, the page's (8471), 8472, 8080 | `Azure watch <name>: not published, port <port> is not a watch's own` |
| The first watch's `azure.env` has a line that gives an address or a mode | `Azure watch: not published, azure.env has a line that gives an address or a mode (Urls, Server__Mode…): its unit sets them` |
| A port an earlier watch has | `Azure watch <name>: not published, port <port> is already another watch's` |

None of these stops the install or the publishing of the rest.

## The site

For each watch, in the `server` block of the site of 011, after the four lines of the server and before
`location / { deny all; }`:

```nginx
    location = /azure-mcp/mcp { proxy_pass http://127.0.0.1:8472/mcp; }
    location = /azure-mcp/api/cloud { proxy_pass http://127.0.0.1:8472/api/cloud; }
```

and, for a watch named `staging` on port 8473, the same two lines with `/azure-mcp-staging/` and `8473`. The `allow`
lines, `deny all`, the proxy settings, the log and the certificate are the site's: nothing is repeated for a watch. No
key is written. With no watch, the site's text is the one of 011, byte for byte.

## What the install says

After `MCP server: published on port 443 for <ranges>`, one line for each watch:

| Watch | Line |
|---|---|
| The first | `Azure watch: published at /azure-mcp/mcp (it asks for its own key)` |
| Named | `Azure watch <name>: published at /azure-mcp-<name>/mcp (it asks for its own key)` |

When another site holds port 443, the printed block has, for each watch, the same two exact paths as the site, each
with its own `allow` and `deny all`: never the whole service.

## `xrc-check`

When a site of ours is there, for each watch that is switched on: one line that says it is published at its path, or
a note that says it is not, with the command to run and the addresses the site has now. A note, not a fault: the setup
is whole, but an AI agent cannot reach that watch. A watch that is started and not enabled counts as on here.

The other way round is a fault (`OFF`): a path of the site whose watch is no longer switched on, or whose port is not
the one in the watch's file. The fix is the same command, which writes the site again.
