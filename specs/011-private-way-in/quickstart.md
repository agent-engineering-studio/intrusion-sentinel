# Quickstart: checking the feature

Contracts: [install](./contracts/install.md), [template](./contracts/template.md). All addresses are examples.

## What an agent may run

```bash
dotnet test IntrusionSentinel.slnx --filter "FullyQualifiedName~McpSiteScriptTests|FullyQualifiedName~SentinelVmTemplateTests"
dotnet test IntrusionSentinel.slnx
bash -n deploy/linux/mcp-site.sh deploy/linux/install.sh
```

Expected: all pass. The tests read the template and the script as text and run the script's functions with a stub in
place of nginx. Nothing is deployed and nothing listens.

## What only a person runs

**1. The site, on a machine with no web site.**

```bash
sudo MCP_ALLOW="10.90.1.0/27" ./install.sh
sudo xrc-check
```

Expected: `MCP server: published on port 443 for 10.90.1.0/27`; `xrc-check` has a line for it. From an address outside
the range every path answers 403. From inside, `/intrusion-mcp/mcp` and `/intrusion-mcp/api/status`
without a key answer 401, and `/`, `/intrusion-mcp/` and `/intrusion-mcp/livez` answer 403. Run the same command again: nothing changes. `sudo MCP_ALLOW=none ./install.sh`
removes the site and nothing else.

**2. The template, switch off.**

```bash
az deployment group what-if -g <group> -f deploy/azure/sentinel-vm.bicep -p <your parameters>
```

Expected, on a machine deployed from the template before this feature: no change.

**3. The template, switch on.** The same command with `privateLink=true`. Expected: the network and the card
**modified** (not replaced), a load balancer and a Private Link service **created**, nothing about the machine itself.
Then the deployment, and the three outputs.

**4. A connection.** From another network, the application's owner creates a private endpoint with
`privateLinkServiceId` (manual request). Expected: it stays *Pending* until a person approves it on the service; after
that, a call to the endpoint's address with a valid read key is answered, and without a key it is refused.

**5. Still going out.** On the machine, `sudo xrc-check`: the watch still reads the logs.

When 2 to 5 pass on a real subscription, the guide stops calling the private way untried.
