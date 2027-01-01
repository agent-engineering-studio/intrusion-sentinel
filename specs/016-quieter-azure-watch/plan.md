# Implementation Plan: A quieter watch of Azure that says what is missing

**Branch**: `016-quieter-azure-watch` | **Date**: 2027-01-01 | **Spec**: [spec.md](./spec.md)

## Summary

Four changes to the watch of Azure. A database server whose audit logs are younger than 7 days is *learning*: its
logins from a new origin stay in the report and go to the channel as one summary a day. The guided setup reads every
host name Azure gives to a database account and to an AI account. One command writes, for the person who runs the
subscription, what the watches cannot read and what to ask. A person can say that a source is not expected in a
workspace.

## Technical Context

**Language/Version**: C# on .NET 10; bash for the setup and the check | **Dependencies**: none new | **Storage**: the
watch's own state file gains the first audit record of each database server; the settings file of a watch keeps its
sources as today (`Azure__Sources__N`) | **Testing**: xUnit; the queries checked by `Kusto.Language` here and by the
emulator in CI; the scripts run with stubs | **Constraints**: the watch only reads; nothing an agent can call changes
what is learning, approved or expected

## Constitution Check

| Principle | Result |
|---|---|
| I. Controlled paths | Pass. No tool is added. Two commands are added for a person on the machine (`azure sources`, `azure request`); the first changes one settings file, the second changes nothing |
| II. Logs are untrusted | Pass. The names in the summary are cleaned as in every message. The request writes the names of the settings, cleaned, and Azure's error only as the kind of gap. A server's name from the logs can only shorten its own learning, never start one again |
| III. A test for every detection | Pass. The rule for a login from a new origin changes: tests for the learning days, their end, the upgrade, the gap in the logs, and the query in `KqlAnalysisTests` and `KqlEngineTests` |
| IV. Defensive and lab-only | Pass. Nothing is sent anywhere new |
| V. The core stays pure | Pass. `CloudGaps`, the learning in `CloudState` and `CloudAlerts`, the placing in `HostProposal` are pure; the Server reads files and asks the workspace |
| VI. Documentation follows behaviour | Pass. `docs/azure/connect.md`, `docs/reference.md`, `CHANGELOG.md` |

For a person to approve, and approved on 2027-01-01: **a login from a new origin in a server's first 7 days is said
in a daily summary, not at once**; and **a person's choice can make a watch healthy while a source is not read**.

## Research

- **The regional names of a database account**: `properties.locations[].documentEndpoint` of
  `Microsoft.DocumentDB/databaseAccounts`, as `https://<account>-<region>.documents.azure.com:443/` (Microsoft Learn,
  `Location.documentEndpoint`).
- **The graph interface** has no property of its own. Its host is the account's name followed by
  `.gremlin.cosmos.azure.com` (seen in the logs) or `.gremlin.cosmosdb.azure.com` (Microsoft's FAQ of the API for
  Gremlin), on an account with the capability `EnableGremlin`. Both are built from the account's own name, which is
  unique in that service: nobody else can own them. They are added only for such an account.
- **The endpoints of an AI account**: `properties.endpoints` of `Microsoft.CognitiveServices/accounts`, a read-only
  dictionary of name and address. Resource Graph expands it with `mv-expand`; the address is taken out with
  `extract`.
- **Where telemetry is sent**: `properties.ConnectionString` of `microsoft.insights/components` holds
  `IngestionEndpoint=https://<region>.in.applicationinsights.azure.com/`. That host serves every organisation of the
  region: it is placed under the platform's group, never under "yours".
- **Defender's alerts in a workspace**: the table `SecurityAlert` exists only with *continuous export* of Defender for
  Cloud to that workspace (or the Microsoft Sentinel connector). Setting it needs Security Admin or Owner. A missing
  table is an HTTP 400 from the query API; a missing role is an HTTP 403.

## Decisions

1. **When a server is learning.** At every reading of the source one more question asks the oldest audit record of
   each server of the last 31 days (`sql-servers`, no rule's), and the query for the new logins returns the same for
   its rows. The watch keeps the oldest it ever saw for each server (`CloudState.SqlServers`) and never moves it
   forward. A server is learning while `now - first < 7 days`. So: a server with old logs is not learning at the
   upgrade, with no step; a gap in the logs cannot start it again, also for a server where nobody new ever logged
   in; a lost state learns again only for a server whose logs really are young. The limit that stays: a server with
   no audit record in the 31 days before the watch first reads it is like a new one.
2. **A learning signal** is a login from a new origin read while its server is learning, and not known. It carries
   `details.learning` with the day the learning ends, and the level `Medium`. It keeps the mark while it is not read
   again; read again after the learning ended, with a login later than its end, it is a login of now and is said.
3. **The summary** is one message in its own lane, at most every 24 hours, for the learning signals not yet said:
   accounts, addresses, servers, every account that is not an application's identity by name with its addresses, the
   identities with the most addresses, each server's last learning day, and that what is seen in these days becomes
   the baseline. Names that do not fit 1500 characters are not marked as said and follow at the pace of any message.
   An application's identity has the form `<guid>@<guid>`: the form proves nothing, which is why addresses are shown.
4. **What never waits**: refused logins, refused logins that then entered, and every other rule are untouched.
5. **When signals are too many to keep**, a login from a known origin goes first, then a learning one, then one
   already said.
6. **The names of a resource** are read by five more questions to Resource Graph, added to the same inventory. The
   placing stays exact. A host that ends like the shared telemetry endpoint is placed under the platform's group with
   the resource that names it.
7. **A gap** is one of: `role` (the workspace refuses), `absent` (the table or the column is not there), `other`.
   `azure request [<settings file>...]` asks each source one light question and writes the gaps, the same gap once
   with its workspaces. `xrc-check --request` runs it as the service's user for every watch of the machine.
8. **`azure check` stops at a refusal**: the other questions would be refused too. One line, `REFUSED`.
9. **A source not expected** is a source left out of `Azure__Sources`, as today. `azure sources list|off|on` writes
   the lines; it refuses to leave none. The report lists them in `sourcesOff`, and the machine's own server does not
   believe a file for it: every source a report does not list is named as not watched, in the answer and in the
   coverage; the check asks a source that is off
   only whether its logs are there, and says so when they are.
10. **The setup** asks, for a source whose logs never reached the workspace, whether it is expected there.

## Project Structure

```text
src/IntrusionSentinel.Core/Cloud/
  CloudQueries.cs      the oldest record of each server, in the query of the new logins
  CloudRules.cs        the detail serverFirst; the check's words
  CloudState.cs        SqlServers; the learning mark; what goes first when full
  CloudAlerts.cs       the summary
  CloudReport.cs       sourcesOff; the note
  CloudWatches.cs      sourcesOff kept when a report is read back
  CloudGaps.cs         new: the kinds of gap and the request
  HostProposal.cs      the shared endings; the ending of the graph interface
src/IntrusionSentinel.Server/Cloud/
  AzureCommand.cs      REFUSED; SKIPPED and PRESENT for a source that is off; azure request
  AzureSetupCommand.cs azure sources
  AzureEnvFile.cs      the sources of a settings file
  CloudWatch.cs        passes the sources that are off to the report
deploy/azure/setup.sh  the four questions; the question about a source that is missing
deploy/linux/xrc-check one fault once; --request; a source that is off
tests/IntrusionSentinel.Core.Tests/Cloud/
docs/azure/connect.md, docs/reference.md, CHANGELOG.md
```
