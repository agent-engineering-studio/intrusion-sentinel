# private/: your organisation's own data

This directory holds what must never be published: the names of your Azure subscriptions, resource groups, workspaces
and identities, the accounts of your people, and the records of your incidents.

Git ignores everything here except this file and [templates/](templates/). The Docker images leave the whole directory
out.

## How to use it

1. Clone or fork the repository for your organisation.
2. Copy the templates you need out of `templates/`, for example:

   ```bash
   mkdir -p private/sentinel-vm private/incidents/2027-01-example
   cp private/templates/vm-runbook.md  private/sentinel-vm/runbook.md
   cp private/templates/cto-request.md private/sentinel-vm/cto-request.md
   cp private/templates/incident-record.md private/incidents/2027-01-example/record.md
   cp private/templates/indicators.csv     private/incidents/2027-01-example/indicators.csv
   ```

3. Replace every `CHANGE-…` value with your own.

| Template | What it is for |
|---|---|
| [cto-request.md](templates/cto-request.md) | What the owner of the Azure subscription must enable before the machine can be created |
| [vm-runbook.md](templates/vm-runbook.md) | The commands to create the machine and install Intrusion Sentinel, with your values |
| [incident-record.md](templates/incident-record.md) | The record of one incident: facts, hypotheses, impact, containment |
| [indicators.csv](templates/indicators.csv) | The indicators of one incident |

## Rules

- Never write a password, a key or a token here. A client id or a workspace id is not a secret, but it still stays here.
- Never move a filled-in file into `templates/`: that directory is published.
- `git status` must never show a file of this directory outside `templates/`. If it does, stop and check `.gitignore`.
- Keep a copy somewhere else: git does not save these files.

The generic guides are [docs/azure/connect.md](../docs/azure/connect.md), [docs/azure/machine.md](../docs/azure/machine.md) and
[docs/azure/ai-attacks.md](../docs/azure/ai-attacks.md).
