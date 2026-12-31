# Implementation Plan: A private way in for an application

**Branch**: `011-private-way-in` | **Date**: 2026-12-31 | **Spec**: [spec.md](./spec.md)

## Summary

Two changes that work alone and meet on the machine. The install learns to write one more nginx site, on port 443, that
serves only `/intrusion-mcp/` to the address ranges a person gives in `MCP_ALLOW`. The template
`deploy/azure/sentinel-vm.bicep` gets a parameter `privateLink`, off by default, that adds an internal Standard load
balancer and a Private Link service in a small subnet of their own, whose range is the one to give to `MCP_ALLOW`.
No code of the server changes.

## Technical Context

**Language/Version**: bash (the install), Bicep (the template), C# on .NET 10 only for the tests | **Dependencies**: none
new; nginx is the one the install already uses for the page | **Storage**: one nginx site file and, when the install
makes it, the page's certificate | **Testing**: xUnit tests that read the two files as text and run the script's
functions with stubs, as `DashboardScriptTests` does; no deployment and no call to Azure from a test or an agent |
**Platform**: Ubuntu 24.04 on Azure for the template; any Debian or Ubuntu host for the site | **Constraints**: with
`MCP_ALLOW` not given and `privateLink` off, nothing differs from today

**Depends on**: the read key of another program (`install.sh --read-key`), delivered apart in the pull request
"a key that only reads". This plan needs nothing of it to work; the guide tells the two together.

## Constitution Check

| Principle | Result |
|---|---|
| I. Controlled paths | Pass. No MCP tool, key role or action changes. The only thing that writes is the install, run by a person as root, and it writes a site of its own |
| II. Logs are untrusted | Pass. Nothing read from a log. What nginx answers to `nginx -t` is printed to the person, never run |
| III. A test for every detection | No detection is added |
| IV. Defensive and lab-only | Pass. Nothing is sent anywhere. The template is never deployed by an agent: a person runs what-if and the deployment (FR-024) |
| V. The core stays pure | Pass. No change in Core or Server |
| VI. Documentation follows behaviour | Pass. `docs/azure/architecture.md`, `docs/azure/machine.md`, `docs/install.md`, `docs/reference.md`, `CHANGELOG.md` |

One thing for a person to approve, outside the principles: this feature changes **who can reach the machine**. It opens
nothing by default, and what it opens on request is behind two locks (a range and a key).

## Decisions

Details and the alternatives are in [research.md](./research.md).

1. **The request is a variable, `MCP_ALLOW`**, like `DASHBOARD_ALLOW` and `TRUSTED_SOURCES`: from the environment or the
   `--env-file`. Addresses and networks separated by spaces or commas. `MCP_ALLOW=none` removes the site. Not given:
   the site is left as it is (published or not), as the install does for its other settings.
2. **The ranges are checked by the rules of `TRUSTED_SOURCES`**, already in the install: IPv4 or IPv6, nothing wider
   than a /8 (IPv4) or a /32 (IPv6). The whole internet is therefore never accepted (FR-003).
3. **A script of its own, `deploy/linux/mcp-site.sh`**, sourced by the install as `dashboard.sh` is. The site file is
   `intrusion-sentinel-mcp`, its first line says who wrote it, and the install removes or rewrites only a file with that
   line (FR-010).
4. **The lock is at the level of the whole site**: `allow` for each range and `deny all` in the `server` block, so a
   stranger gets the same refusal for every path. Inside, `/intrusion-mcp/` goes to `127.0.0.1:8470`; every other path
   answers 404 with no body. `server_tokens off` (FR-004).
5. **Another site on port 443 means no publishing.** If nginx's whole configuration (`nginx -T`) has a `listen` on 443
   in a file that is not ours, the install does not publish, says so, and prints the block to add by hand (FR-010). A
   customer who already serves 443 adds the block to their own site, as today.
6. **The certificate**: `MCP_CERT` and `MCP_CERT_KEY` name the files of a certificate a person holds; without them the
   site uses the self-signed certificate the install already makes for the page (made here if the page is not
   published). A certificate for a name is another specification.
7. **Idle connections**: `keepalive_timeout 60s` in the site, under nginx's default and far under Private Link's five
   minutes (FR-007). The proxy lines are those of the printed block, `X-Real-IP` included (FR-006).
8. **Checked before it is on**: `nginx -t`; on a refusal the answer is read first, the site is removed, the answer is
   shown and the install goes on without the site, as `dashboard.sh` does (FR-011).
9. **`xrc-check` gets one line** for the site: published and for which ranges, or refused by nginx, or nginx stopped
   (FR-013).
10. **The template: one switch and one range.** `privateLink` (bool, false) and `privateLinkPrefix` (default
    `10.90.1.0/27`), a range added to the machine's network only when the switch is on. It holds the load balancer's
    front end and the service's NAT addresses, and it is the range for `MCP_ALLOW` (FR-023).
11. **The load balancer**: internal, Standard, one front end, one back-end pool with the machine's network card, one
    rule TCP 443 to 443 with TCP reset on and a 4-minute idle time, one **TCP** probe on 443. A TCP probe only opens a
    connection: no key, no request, no answer of the server (FR-020).
12. **The Private Link service**: empty `visibility.subscriptions` and empty `autoApproval.subscriptions` (found by
    role only, every connection approved by a person), `enableProxyProtocol` false, one dynamic NAT address (FR-016).
13. **Nothing else changes in the network**: no new rule in the firewall and no public address. The call arrives from
    inside the machine's own network, which Azure's default rules already let in; nginx's `allow` is the lock. The
    machine keeps its public address, which stays its way out behind an internal Standard load balancer (FR-018, FR-019).
14. **Off means identical**: every new resource has `if (privateLink)`, and the two changed resources (the network and
    the card) get their extra part through a conditional value that is empty when off (FR-014).
15. **Outputs**: `privateLinkServiceId`, `privateLinkAlias` and `privateLinkRange`, empty when off (FR-017).

## Project Structure

```text
deploy/linux/mcp-site.sh                 new: the site, its check, its removal
deploy/linux/install.sh                  MCP_ALLOW, MCP_CERT, MCP_CERT_KEY read and checked; mcp-site.sh sourced; the
                                         printed block says how to publish instead
deploy/linux/install.env.example         the three variables
deploy/linux/xrc-check                   one line for the site
deploy/azure/sentinel-vm.bicep           privateLink, privateLinkPrefix, the new resources, three outputs
tests/IntrusionSentinel.Core.Tests/McpSiteScriptTests.cs        new
tests/IntrusionSentinel.Core.Tests/Cloud/SentinelVmTemplateTests.cs   new (or added to the tests of the template, if any)
docs/azure/architecture.md, docs/azure/machine.md, docs/install.md, docs/reference.md, CHANGELOG.md
.github/workflows (release packaging)    mcp-site.sh in the package, where dashboard.sh is listed
```

## What is not proven here

- **The template is not deployed.** No agent runs what-if or a deployment, and this machine has no Bicep compiler: the
  tests read the template as text. A person runs `az deployment group what-if` with the switch off (no change) and on
  (only the new pieces), then the deployment, then asks for a private endpoint from another network. Until then the
  guide calls the private way untried (FR-027).
- **A network card changed in place.** Adding the card to a back-end pool should not restart the machine (FR-022): the
  what-if of a person on an existing machine is what shows it.
- **nginx on a real machine.** The script's functions are run with a stub of nginx; the site is first really served on
  a person's install.
