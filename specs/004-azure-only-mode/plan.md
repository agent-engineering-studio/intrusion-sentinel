# Implementation Plan: Azure-only mode

**Branch**: `004-azure-only-mode` | **Date**: 2026-12-29 | **Spec**: [spec.md](./spec.md)

## Summary

Three parts, each useful alone and delivered in this order.

1. **Teams as an alert channel.** A second `IAlertSender` posts the same plain text to a Teams workflow. `xrc-alerts teams` stores
   its address. The alerts are on when at least one channel is set.
2. **The mode.** One machine-wide setting, `Perimeter:AzureOnly`, in a file that every unit reads. Each caller of an outside service
   asks one pure function before it calls, and a handler on every outgoing HTTP client refuses a host that is not Microsoft's.
3. **Microsoft's sources.** With the mode on, the places come from the workspace (`geo_info_from_ip_address`), the server's own
   place from the machine's metadata, and the registration and reputation from Microsoft Graph.

No MCP tool, action or key role is added or changed.

## Technical Context

**Language/Version**: C# on .NET 10; Bash for the two root scripts

**Primary Dependencies**: none new. `Azure.Identity` is already there. Teams, Graph and the metadata service are plain HTTP calls

**Storage**: `/etc/intrusion-sentinel/alerts.env` (the Teams address, next to the Telegram token) and a new
`/etc/intrusion-sentinel/perimeter.env` (the mode, and the workspace the places are asked from). No new state file

**Testing**: xUnit; fake HTTP handlers and a fake credential. No test calls Teams, Graph or Azure

**Constraints**: read-only; the Teams address is a secret; the place of an address is asked in the background, never while a
page waits; a `geo_info_from_ip_address` query counts against Azure's five concurrent queries per identity

## Constitution Check

| Principle | Result |
|---|---|
| I. Controlled paths | Pass. No tool and no action is added. `report-abuseipdb` is refused in the mode, which narrows an existing action. The new script only writes a setting, as root, like `xrc-alerts` |
| II. Logs are untrusted | Pass. Log text reaches Teams as text runs, which Teams does not format. Only parsed IP addresses enter the places query. What Graph answers is cleaned and marked untrusted |
| III. A test for every detection | **Open, as in 003.** No real answer of Graph, of the workspace or of Teams is available. The tests use Microsoft's documented examples with RFC 5737 addresses. They prove the mapping, not that the services answer so |
| IV. Defensive and lab-only | Pass. Nothing is attacked. The agent that writes this code calls none of these services |
| V. The core stays pure | Pass. The policy, the Teams payload, the places query, the region table and the mapping of Graph's answers are pure, in Core. HTTP, tokens and files are in Server |
| VI. Documentation follows behaviour | Pass. `docs/reference.md`, `docs/azure.md`, `docs/azure-vm.md` and `CHANGELOG.md` in the same pull request |

## Structure

```text
src/IntrusionSentinel.Core/Perimeter/
├── OutsidePolicy.cs        # is this service allowed in the mode? the list of what is refused; Microsoft's hosts
├── TeamsMessage.cs         # plain text to a Teams card of text runs; checks a workflow address
├── PlaceQuery.cs           # the KQL for a batch of addresses, and its answer to places
├── AzureRegions.cs         # region name to coordinates
└── MicrosoftIntelligence.cs# Graph's reputation and whois to ReputationEntry and RegistryInfo
src/IntrusionSentinel.Server/Alerts/
├── TeamsAlertSender.cs     # posts the card; scrubs the address from every error
└── AlertChannels.cs        # sends to every channel that is on
src/IntrusionSentinel.Server/Perimeter/
├── PerimeterOptions.cs     # Perimeter:AzureOnly, WorkspaceId, ManagedIdentityClientId
├── PerimeterHandler.cs     # refuses a host that is not Microsoft's, on every outgoing client
├── WorkspacePlaces.cs      # IGeoLocator: answers from memory, asks the workspace in the background
├── MetadataSiteLocation.cs # ISiteLocation from the machine's metadata
└── GraphIntelligence.cs    # the two Graph calls
deploy/linux/xrc-alerts     # + teams, and status and test for each channel
deploy/linux/xrc-perimeter  # new: on | off | status
```

## Decisions

- **`xrc-perimeter`, its own file, not a line in `alerts.env` or `azure.env`.** The mode must reach the watch of the machine and
  every watch of a workspace. `azure.env` cannot be read by the first: it holds another key. A file of its own, in every
  unit's `EnvironmentFile`, has one meaning and one owner. `xrc-perimeter on` also copies the workspace id and the identity's
  client id from `azure.env`, so that the watch of the machine can ask the places.
- **Two guards, not one.** Each caller checks `OutsidePolicy` and says why it did not call: that gives the clear reasons the
  spec asks for. `PerimeterHandler` refuses any other host anyway: that is what makes "zero calls" true if a caller is
  forgotten. The handler lets through only `https` to Microsoft's names (see [research](./research.md)) and the metadata address.
- **A set key does not win.** In the mode the reputation keys and the Telegram token are read and ignored, and the start-up
  log names each one that is ignored.
- **Text runs, not a text block.** A Teams text block reads a subset of Markdown, so a host name in a log could become a
  link. A run of text is shown as it is. One block for each line, because a run does not keep line breaks.
- **The alerts are on when a channel is on.** `AlertOptions.Enabled` becomes "Telegram or Teams". With both, a message
  counts as sent when at least one took it, and the other's failure is logged: trying again would repeat it in the channel
  that did take it. A channel that keeps refusing is in the log and in `xrc-alerts test`.
- **The same warning about Application Insights.** Its tracing would record the Teams address as it records Telegram's:
  with it on, Teams is switched off at start-up, with the same message.
- **Places from memory.** `IGeoLocator.Locate` is not asynchronous and a page must not wait for Azure. `WorkspacePlaces`
  answers what it knows, queues what it does not, and asks the workspace for up to 200 addresses in one query, at most once
  every 30 seconds. An answer is kept 24 hours; an address with no place is kept too, so that it is not asked again.
- **The owner of the network from the file, if it is there** (FR-019). The answer's attribution names both sources.
- **The country as Microsoft writes it.** The function gives a name, not a two-letter code. The code is found from .NET's own
  list of regions; a name that is not there keeps the name and no code.
- **No fallback.** Without the Graph permission the dossier has a note that names the permission. Nothing else is asked.
- **Version 0.12.0**: new features, nothing removed.

## Data model

- **PerimeterOptions**: `AzureOnly` (bool, default false), `WorkspaceId`, `ManagedIdentityClientId`.
- **AlertOptions.Teams**: `WorkflowUrl` (secret). `Enabled` = Telegram set or Teams set, after the mode is applied.
- **Refusal**: `service` (telegram, rdap, crowdsec-cti, abuseipdb, greynoise, site-location, geo-download, abuse-report),
  `reason`. Listed at start-up, in `azure check`, in `/api/health`.
- **Place**: the existing `GeoLocation`, with `Attribution` saying the source.
- **Dossier**: the existing `RegistryInfo` and `ReputationEntry`, provider `microsoft-ti`; a note when a part is missing.

## Contracts

[contracts/settings.md](./contracts/settings.md): the settings, the two commands, the Teams payload, the queries and calls.

## Callers

Every place of the server that sends something out, read on 2026-12-30 (task T001), and what the mode does with it.

| Caller | To | In the mode |
|---|---|---|
| `TelegramAlertSender` | Telegram | Not built: the token is ignored at start-up. Its client is behind `PerimeterHandler` anyway |
| `TeamsAlertSender` | the Teams workflow (Microsoft) | As before, behind `PerimeterHandler` |
| `InvestigationService` (RDAP, CrowdSec CTI, AbuseIPDB, GreyNoise) | outside services | Not asked; the client is behind `PerimeterHandler` and follows no redirect |
| `InvestigationService` (reverse DNS) | the machine's resolver | As before. It is not in the spec's list: on an Azure machine the resolver is Azure's. `INVESTIGATION_REVERSE_DNS=off` turns it off |
| `ActionWatcher` (AbuseIPDB report) | outside service | Refused when asked, and not filed when approved before the mode |
| `HttpSiteLocation` | services that locate the server | Not registered: `MetadataSiteLocation` reads the machine's metadata |
| `GeoDatabaseLoader` | nothing (reads a file) | Only the owners of the networks are read. The download is `xrc-geo update`, refused in the mode |
| `LogAnalyticsClient`, `WorkspacePlaces` | the workspace (Microsoft) | The logs as before; also the places |
| `GraphIntelligence` | Microsoft Graph | Only in the mode |
| `MachineRoles`, the OpenID Connect handler (spec 005) | Azure Resource Manager, Microsoft's sign-in | As before: Microsoft's |
| Azure Monitor exporter | Application Insights (Microsoft) | As before, when a connection string is set |
| `AgentWorker` (agent mode), `BlobByteLogStore` (collector mode) | the customer's own collector and storage | Not changed: they are other modes of the server, not the watch on an Azure machine |

## Order of work

1. Teams channel (User Story 1): pure payload and address check, sender, the channels together, `xrc-alerts teams`, the logs.
2. The mode (User Story 2): policy, options, handler, each caller, `xrc-perimeter`, the units, `azure check`.
3. The map (User Story 3): places query, region table, the two Server classes, registration.
4. The dossier (User Story 4): mapping, the Graph client, the notes.
5. The guides, the reference, the changelog; the two reviewers; version 0.12.0.
