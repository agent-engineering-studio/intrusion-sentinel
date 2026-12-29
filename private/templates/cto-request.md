# CHANGE-vm-name: what to enable on Azure

**Confidential, internal use.** It holds the names of accounts and resources: do not publish it. It holds no password
and no key.

Date: CHANGE-date. Say here whether the commands were already tried on your Azure.

## Goal

Create a small machine, `CHANGE-vm-name`, with Intrusion Sentinel. It reads the Azure logs of CHANGE-application and
warns on Telegram. On Azure it only reads: it changes nothing and blocks nothing.

## What gets created

| Item | Value |
|---|---|
| Subscription of the machine | `CHANGE-subscription` |
| Resource group | `CHANGE-group` (new, only for this) |
| Region | CHANGE-region |
| Machine | `CHANGE-vm-name`, Ubuntu 24.04, 2 vCPU, 4 GB of memory |
| Identity of the machine | `CHANGE-identity` |
| Logs to read | workspace `CHANGE-workspace`, group `CHANGE-workspace-group`, subscription `CHANGE-app-subscription` |
| Terminal | only through Bastion or a VPN, never from the Internet |

Keep the machine out of the subscription of the application it watches: whoever takes control of that subscription
could otherwise switch the watching off too.

## Who gets which permission

| Who | Role | Where |
|---|---|---|
| CHANGE-account-1 | Contributor | only `CHANGE-group` |
| CHANGE-account-2 | Contributor | only `CHANGE-group` |
| Identity `CHANGE-identity` | Log Analytics Data Reader | only `CHANGE-workspace` |

The accounts can create, change and delete the resources of the group. They cannot assign roles and cannot change the
application.

## Before starting

- Whoever runs the commands is *Owner* of the machine's subscription, and *Owner* or *User Access Administrator* on the
  workspace.
- The accounts have multi-factor authentication on.
- Use **Azure Cloud Shell (Bash)**, in one session from start to end: the steps share variables.

## Commands

### Step 0. Check the accounts

```bash
for U in CHANGE-account-1 CHANGE-account-2; do
  az ad user show --id "$U" --query "{name:displayName, account:userPrincipalName}" -o table
done
```

Both must appear. If one gives an error, stop and correct the address, here and in step 3.

### Step 1. Create the group

```bash
az account set --subscription "CHANGE-subscription"
az group create -n CHANGE-group -l CHANGE-region
RG_ID=$(az group show -n CHANGE-group --query id -o tsv)
```

### Step 2. Register the services

```bash
for P in Microsoft.Compute Microsoft.Network Microsoft.ManagedIdentity; do
  az provider register --namespace $P
done
```

### Step 3. Give the accounts access, on that group only

```bash
for U in CHANGE-account-1 CHANGE-account-2; do
  az role assignment create --assignee "$U" --role "Contributor" --scope "$RG_ID"
done
```

### Step 4. Create the identity of the machine

```bash
az identity create -g CHANGE-group -n CHANGE-identity -l CHANGE-region
ID_VM=$(az identity show -g CHANGE-group -n CHANGE-identity --query principalId -o tsv)
```

### Step 5. Let the identity read the logs

Repeat for each workspace (production, staging…).

```bash
LAW_ID=$(az monitor log-analytics workspace show --subscription "CHANGE-app-subscription" \
  -g CHANGE-workspace-group -n CHANGE-workspace --query id -o tsv)
az role assignment create --assignee-object-id "$ID_VM" \
  --assignee-principal-type ServicePrincipal \
  --role "Log Analytics Data Reader" --scope "$LAW_ID"
```

### Step 6. Check

```bash
az role assignment list --scope "$RG_ID" --query "[].{who:principalName, role:roleDefinitionName}" -o table
az role assignment list --scope "$LAW_ID" --query "[?principalId=='$ID_VM'].roleDefinitionName" -o tsv
az identity show -g CHANGE-group -n CHANGE-identity --query clientId -o tsv
```

The result is right when it shows the accounts with `Contributor`, then `Log Analytics Data Reader`, then a code. The
code is the client id of the identity: it is not a password, and Intrusion Sentinel needs it.

## Still to find out

- [ ] Whether the machine is reached through Bastion or a VPN
- [ ] Who looks after the machine and who answers the alerts, out of hours too
- [ ] Which logs reach the workspace: SQL audit, Defender alerts, firewall (WAF) logs
- [ ] Who confirms the list of outside services the application may call, starting from a clean copy
- [ ] DNS name and HTTPS certificate, if the MCP server is published
- [ ] Who tells the data protection officer that alerts hold host names, accounts and IP addresses
