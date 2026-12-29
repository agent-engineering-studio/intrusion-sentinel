# Implementation Plan: A complete setup on Azure after one sign-in

**Branch**: `007-azure-setup` | **Date**: 2026-12-29 | **Spec**: [spec.md](./spec.md)

## Summary

Two programs and one check.

- **`deploy/azure/setup.sh`**, on the person's computer, after `az login`. It asks Azure, not the person: the
  subscriptions, the workspaces, the resources and their host names, what the person may do. It creates the machine with
  the existing template, gives the roles or prints one request, installs Intrusion Sentinel on the machine and drives the
  second program there. It asks only for decisions.
- **`IntrusionSentinel.Server azure …`**, on the machine, grows the commands the setup needs: `azure init` writes the
  settings, `azure hosts propose|set|add|remove|list` handles the approved hosts without numbering by hand. The logic
  that matters (placing a host, editing the settings file) is C#, pure where it can be, with tests.
- **`xrc-check`**, on the machine: is the setup whole.

## Technical Context

**Language/Version**: Bash and the Azure command line on the person's computer; C# on .NET 10 and Bash on the machine

**Primary Dependencies**: none new. The setup uses only `az` (and `az rest` for what has no sub-command), no extension

**Storage**: the settings files that exist (`azure.env`, `azure.d/<name>.env`, `alerts.env`); no new state file. What is
done is read back from Azure and from the machine at each start

**Testing**: xUnit for the C#; the scripts run in the tests against a stand-in `az` that answers from stored files, as
the other scripts of the toolkit are tested. Nothing in the tests calls Azure

**Constraints**: no port is opened on the machine; no secret in a command line or in what Azure keeps; the output Azure
returns from a command on the machine is cut to its last 4 KB

## Constitution Check

| Principle | Result |
|---|---|
| I. Controlled paths | Pass. No MCP tool, no action. The new commands write settings on the machine and are run by a person's sign-in, as `xrc-alerts` is. The setup gives a role only when the person names it |
| II. Logs are untrusted | Pass. The hosts the application called come from logs: they are compared, shown in a form that cannot be clicked, and never approved without a person's yes. Only exact host names enter a settings file |
| III. A test for every detection | Not applicable: no detection is added. The placing of hosts has its tests |
| IV. Defensive and lab-only | Pass. The agent that writes this calls no Azure service: the setup is tried with a stand-in, and a person tries it on a real subscription |
| V. The core stays pure | Pass. `HostProposal` is pure. Files and Azure are in Server and in the script |
| VI. Documentation follows behaviour | Pass. `docs/azure.md`, `docs/azure-vm.md`, `docs/reference.md`, `CHANGELOG.md` |

## Research

Read on Microsoft Learn on 2026-12-29. Nothing was tried against a real subscription.

- **Reaching a machine with no port open**: the managed Run Command (`az vm run-command create`) runs a script through the
  machine's agent. It takes `--protected-parameters` for secrets, which Microsoft describes as the secure way to pass
  them; on Linux a named parameter becomes an environment variable of the script. So the open point of the spec is
  answered on paper: the address of the Teams channel goes as a protected parameter. The keys never travel: they are made
  on the person's computer and only their fingerprints are sent.
- **Its output is cut to the last 4 KB.** So the machine answers in pages, and every answer says whether more follows.
- **Running it needs** the permission `Microsoft.Compute/virtualMachines/runCommand/write` (*Virtual Machine Contributor* or
  more). A *Contributor* of the resource group has it.
- **What the person may do**: `GET {scope}/providers/Microsoft.Authorization/permissions` lists the actions and the
  exceptions of the signed-in person at a scope. Giving a role needs `Microsoft.Authorization/roleAssignments/write`
  (*Owner*, *User Access Administrator*, *Role Based Access Control Administrator*). A *Contributor* has it among the
  exceptions. The setup reads this before it needs it.
- **The host names of the resources**: Azure Resource Graph answers for every subscription the person can read in one
  question, with the properties that hold a host name for each kind of resource (the default and custom names of a web
  app, the endpoints of a storage account, of Cosmos DB, of a key vault, of AI services, the address of a container app,
  of API Management, of SignalR, of App Configuration, of Service Bus, of a SQL server). **Not verified**: the exact
  property of each kind. The list is one table in the script, and a kind that is missing only leaves its hosts in the
  group "not placed".

## Decisions

- **The placing happens on the machine, in C#.** The script sends the list of the resources' host names; the machine reads
  the hosts the application called, with the query the watch itself uses, and places each. One implementation, tested,
  instead of a comparison written in shell.
- **Exact match, case-insensitive, nothing else.** No suffix, no pattern, no "looks like". A resource's host name is taken
  from what Azure returns, never built from the resource's name.
- **Three groups and a fourth that is never proposed**: yours, Microsoft's platform, not placed; internal addresses and
  the metadata address are shown apart, with why approving them would switch their watch off.
- **A resource created in the last 30 days is marked new.**
- **The keys are made on the person's computer** (`openssl rand`), shown once there, and only the SHA-256 goes to the
  machine. Nothing secret is ever in the machine's answer.
- **Idempotent by reading, not by remembering.** No state file: each start asks Azure and the machine what exists.
- **One request for the administrator**, printed at the end and saved to a file the person can send: every `az` command
  with the names filled in.
- **The approved hosts live in the settings file as today** (`Azure__ApprovedHosts__N`), written by the command with the
  numbers in order. A person can still edit the file by hand.

## Order of work

1. On the machine: `HostProposal` (pure), the settings file editor, `azure hosts …`, `azure init`, `xrc-check`.
2. On the person's computer: `setup.sh`, in the order of its questions, against the stand-in.
3. The guides; the safety reviewer; a person's try on a real subscription.
