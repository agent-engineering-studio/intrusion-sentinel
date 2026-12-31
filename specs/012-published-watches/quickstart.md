# Quickstart: checking the feature

Contract: [install](./contracts/install.md). All addresses are examples.

## What an agent may run

```bash
dotnet test IntrusionSentinel.slnx --filter "FullyQualifiedName~McpSiteScriptTests"
dotnet test IntrusionSentinel.slnx
bash -n deploy/linux/mcp-site.sh deploy/linux/install.sh deploy/linux/xrc-check
```

Expected: all pass. The tests run the script's functions with stubs in place of nginx and systemctl, on a folder of
settings made for the test. Nothing is installed and nothing listens.

## What only a person runs

On a machine with the first watch and a watch named `staging` switched on:

```bash
sudo MCP_ALLOW="192.0.2.10" ./install.sh
sudo xrc-check
```

Expected: `MCP server: published on port 443 for 192.0.2.10`, then `Azure watch: published at /azure-mcp/mcp …` and
`Azure watch staging: published at /azure-mcp-staging/mcp …`; `xrc-check` has a line for each.

From `192.0.2.10`:

| Call | Answer |
|---|---|
| `/azure-mcp/mcp`, `/azure-mcp/api/cloud`, `/azure-mcp-staging/mcp` without a key | 401 |
| `/azure-mcp/api/cloud?hours=24` with the first watch's key | 200 |
| The same with the key of the machine's server, or of the other watch | 401 |
| `/azure-mcp/`, `/azure-mcp/healthz`, `/azure-mcp-staging/livez` | 403 |

From any other address: 403 for every path.

Then `sudo systemctl disable --now intrusion-sentinel-azure@staging` and the install again: the line for `staging` is
gone, and `/azure-mcp-staging/mcp` answers 403.
