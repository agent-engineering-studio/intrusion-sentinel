# Implementation Plan: The watches of Azure, published with the MCP server

**Branch**: `012-published-watches` | **Date**: 2026-12-31 | **Spec**: [spec.md](./spec.md)

## Summary

The site that `deploy/linux/mcp-site.sh` writes on port 443 gets two more lines for each watch of Azure that is
switched on: its MCP server and its report, on a path of the watch's own. The watches are read from the files a person
already wrote for them. No code of the server changes, and no watch's service changes.

## Technical Context

**Language/Version**: bash (the install); C# on .NET 10 only for the tests | **Dependencies**: none new | **Storage**:
the same nginx site file as specification 011 | **Testing**: xUnit tests that run the script's functions with stubs of
nginx and systemctl and a folder of settings made for the test; nothing listens | **Platform**: any Debian or Ubuntu
host with the package | **Constraints**: with no watch switched on, the site's text is identical to today's

## Constitution Check

| Principle | Result |
|---|---|
| I. Controlled paths | Pass. No MCP tool, key role or action changes. The install, run by a person as root, writes its own site |
| II. Logs are untrusted | Pass. Nothing is read from a log. A watch's name and port come from a file only root writes, and are still checked against a pattern before they reach the site: a name is never copied into nginx unchecked |
| III. A test for every detection | No detection is added |
| IV. Defensive and lab-only | Pass. Nothing is sent anywhere; no agent publishes on a real machine |
| V. The core stays pure | Pass. No change in Core or Server |
| VI. Documentation follows behaviour | Pass. `docs/azure/connect.md`, `docs/install.md`, `docs/reference.md`, `docs/azure/architecture.md`, `CHANGELOG.md` |

One thing for a person to approve: this feature changes **what can be reached** on a machine whose site is published.
The watches come behind the same two locks as the server, and each has a key of its own.

## Decisions

Details are in [research.md](./research.md).

1. **No request of its own.** The watches are published whenever the site is (`MCP_ALLOW` given). A person who does not
   want a watch reachable switches it off, or does not publish.
2. **Which watches**: the first when `/etc/intrusion-sentinel/azure.env` exists and its unit is enabled; a named one
   when `azure.d/<name>.env` exists and `intrusion-sentinel-azure@<name>` is enabled. "Enabled" is what a person does
   to switch a watch on (FR-005).
3. **The paths**: `/azure-mcp/` and `/azure-mcp-<name>/`, the names the guide already uses for the block by hand.
4. **Two exact paths for each watch**: `…/mcp` to the watch's `/mcp` and `…/api/cloud` to its `/api/cloud`. Not the
   whole service: its `/healthz`, `/livez`, `/brand` and `/logo` answer without a key (FR-002).
5. **The port**: 8472 for the first watch, as its unit and the install have it; for a named one the single line
   `Urls=http://127.0.0.1:<port>` of its file, the same line its unit insists on. Refused: no such line, or one more
   line that gives an address or a mode (the pattern of the unit); a port under 1024 or over 65535; 8470 (the server),
   the page's port, 8472 for a named watch, 8080 (CrowdSec's local API); a port another watch already took. The first
   watch is left out when its file has a line that would win over its unit's port or mode.
6. **The name**: `^[a-z0-9]{1,20}$`, checked before it is written into the site. Anything else is left out and
   said (FR-006).
7. **One function lists the watches**, `mcp_watches`, one line each: path, port, name. The site's text, the lines the
   install says, and the block printed for a customer's site all read it, so they cannot disagree.
8. **Not given, not touched.** A run without `MCP_ALLOW` leaves the site as it is (FR-009), as in 011: an upgrade never
   publishes more than a person asked for. `xrc-check` names the watches that are on and not in the site (FR-011).
9. **`xrc-check`** reads the site's own lines to say what is published, and the units to say what is on. It looks both
   ways: a watch that is on and not in the site is a note; a path whose watch is off, gone or on another port is a
   fault.

## Project Structure

```text
deploy/linux/mcp-site.sh                 mcp_watches; the site's text and the printed block read it; lines said
deploy/linux/install.sh                  header and final text only
deploy/linux/xrc-check                   the watches published, and those switched on that are not
deploy/linux/install.env.example         one sentence
tests/IntrusionSentinel.Core.Tests/McpSiteScriptTests.cs
docs/azure/connect.md, docs/azure/architecture.md, docs/install.md, docs/reference.md, CHANGELOG.md
```

## What is not proven here

- **nginx on a real machine.** The functions run with a stub of nginx. The site with watches is first really served on
  a person's install.
- **A watch through the private way.** No person tried the private way of 011 yet.
