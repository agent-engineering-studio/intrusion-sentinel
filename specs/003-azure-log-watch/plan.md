# Implementation Plan: Azure log watch

**Branch**: `feat/azure-log-watch` | **Date**: 2026-12-28 | **Spec**: [spec.md](./spec.md)

## Summary

A new `Server:Mode` value, `azure`. A background service sends fixed KQL queries to the Log Analytics query API every minute. Pure
functions in Core write the queries, read the answers, turn rows into signals and decide the messages. One read-only MCP tool,
`intrusion_cloud_alerts`, and `GET /api/cloud` return what was found.

## Technical Context

**Language/Version**: C# on .NET 10

**Primary Dependencies**: `Azure.Identity` (new, Microsoft): tokens from a managed identity. The query API is one POST: no other package

**Storage**: `cloud-state.json` in the service's state folder

**Testing**: xUnit; a fake HTTP handler and a fake credential. No test calls Azure

**Constraints**: read-only; five concurrent queries per identity in Azure, so queries run one after the other

## Constitution Check

| Principle | Result |
|---|---|
| I. Controlled paths | Pass. The tool is `ReadOnly = true`. In this mode no writing tool is registered |
| II. Logs are untrusted | Pass. Log text never enters a query. It is cleaned, marked `untrusted`, and defanged in messages |
| III. A test for every detection | **Open.** No real rows were available. The tests use rows in the shape our own queries return, with RFC 5737 addresses, and the web firewall's from Microsoft's documented example. They prove the logic, not that Azure answers like that. T016 closes it; until then the feature is called experimental |
| IV. Defensive and lab-only | Pass. Nothing is attacked. The agent that writes this code does not call Azure |
| V. The core stays pure | Pass. HTTP, credentials, files and timers are in Server |
| VI. Documentation follows behaviour | Pass |

## Structure

```text
src/IntrusionSentinel.Core/Cloud/
├── CloudPolicy.cs        # what is approved, the thresholds
├── CloudQueries.cs       # the KQL
├── CloudTable.cs         # reads the API's answer
├── CloudRules.cs         # rows to signals
├── CloudState.cs         # what is known: signals, sources, what was said
└── CloudAlerts.cs        # state to messages, Italian and English
src/IntrusionSentinel.Server/Cloud/
├── AzureOptions.cs, LogAnalyticsClient.cs, CloudWatch.cs, CloudRegistration.cs, AzureCommand.cs
src/IntrusionSentinel.Server/Tools/CloudTools.cs
deploy/linux/intrusion-sentinel-azure.service
```

## Decisions

- **Its own planner, not `AlertPlanner`**: that one is about addresses and a host. Here each rule has its own pace (one message every 10
  minutes, listing what is new), so a flood of one rule cannot hide another. No shared hourly cap.
- **A rolling window by arrival time** (60 minutes, or back to the last good reading, at most 24 hours) and a key per signal, instead of a
  cursor: late and repeated rows need no special case. The count is that of one reading, and the answer says so.
- **Exact hosts are compared twice**, in the query and in Core, so a mistake in one does not hide a host.
- **`managed-identity` by default, never `DefaultAzureCredential`**: the server must not pick up a developer's sign-in by accident.
- **No redirect is followed**: the token goes only to `api.loganalytics.azure.com`.
