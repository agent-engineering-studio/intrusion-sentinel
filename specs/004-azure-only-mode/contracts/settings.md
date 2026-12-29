# Contract: settings, commands and calls

## Settings

| Setting | File | Meaning |
|---|---|---|
| `Alerts__Teams__WorkflowUrl` | `alerts.env` | Secret. The address of the Teams workflow. Only `https`, only Microsoft's workflow hosts |
| `Perimeter__AzureOnly` | `perimeter.env` | `true`: no call to a service outside Microsoft. Default `false` |
| `Perimeter__WorkspaceId` | `perimeter.env` | The workspace the places are asked from |
| `Perimeter__ManagedIdentityClientId` | `perimeter.env` | The identity that asks, when the machine has more than one |

## Commands (root)

| Command | What it does |
|---|---|
| `xrc-alerts teams` | Asks the address (hidden), checks it, sends a test message, stores it |
| `xrc-alerts test` | Sends a test message to each channel that is on, and says the outcome of each |
| `xrc-alerts status` | Says which channels are on, never a secret |
| `xrc-alerts off` | As today; `xrc-alerts off teams` removes only Teams |
| `xrc-perimeter on` | Writes the mode and the workspace, restarts the toolkit's services, prints what is now refused |
| `xrc-perimeter off` | Removes the mode, restarts the services |
| `xrc-perimeter status` | Says whether the mode is on and what is refused |

## What a person and an agent see

- Start-up log: `alerts: on (teams)`, `alerts: on (telegram, teams)` or `alerts: OFF (no channel configured: nobody will be warned)`.
- Start-up log, mode on: `azure-only: on. Refused: telegram, rdap, …`. Each ignored key or token is named, never its value.
- `azure check`: one line `azure-only: on` or `azure-only: off`, and the alert channels.
- `/api/health`: `azureOnly` (bool) and `alertChannels` (names).
- A dossier in the mode: notes such as `registry: off (azure-only mode)`,
  `reputation: Microsoft Graph refused (give the identity ThreatIntelligence.Read.All)`.
- `intrusion_act` with `report-abuseipdb` in the mode: refused, reason `azure-only mode: no report leaves to an outside service`.

## Outgoing calls in the mode

| To | Why |
|---|---|
| The Teams workflow address | Alerts |
| `api.loganalytics.io`, `api.loganalytics.azure.com` | The logs, and the places |
| `graph.microsoft.com` | Registration and reputation |
| `login.microsoftonline.com`, the metadata address | Tokens, the machine's region |

Everything else is refused by `PerimeterHandler`.

## The places query

Only addresses that parse as IP addresses enter the query, written by the server:

```kusto
datatable(ip: string) ["192.0.2.10", "198.51.100.7"]
| extend g = geo_info_from_ip_address(ip)
| project ip, country = tostring(g.country), state = tostring(g.state), city = tostring(g.city),
    latitude = toreal(g.latitude), longitude = toreal(g.longitude)
```
