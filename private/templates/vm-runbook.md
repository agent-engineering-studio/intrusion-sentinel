# CHANGE-vm-name: creating the machine

**Confidential, internal use.** It holds the names of resources: do not publish it. It holds no password and no key.

Date: CHANGE-date. Say here whether the commands were already tried on your Azure. The generic guide is
[docs/azure/machine.md](../../docs/azure/machine.md).

## Values

| What | Value |
|---|---|
| Subscription of the machine | `CHANGE-subscription` |
| Resource group | `CHANGE-group` |
| Machine | `CHANGE-vm-name` |
| Identity | `CHANGE-identity`, client id `CHANGE-client-id` |
| Production workspace | `CHANGE-workspace-prod`, group `CHANGE-workspace-group`, subscription `CHANGE-app-subscription` |
| Staging workspace | `CHANGE-workspace-staging`, group `CHANGE-workspace-group-staging` |
| Sites the logs belong to | `CHANGE-site-prod`, `CHANGE-site-staging` |

## 1. Prepare the computer

From the directory of the repository:

```bash
az login
az account set --subscription "CHANGE-subscription"
az bicep build --file deploy/azure/sentinel-vm.bicep --stdout > /dev/null && echo "template is valid"
ssh-keygen -t ed25519 -f ~/.ssh/CHANGE-key-name
```

Give the key a passphrase. The file without `.pub` is the private key: send it to nobody.

## 2. Write the values

```bash
GROUP=CHANGE-group
IDENTITY=$(az identity show -g CHANGE-group -n CHANGE-identity --query id -o tsv)
OFFICE='[]'                 # nobody for now: open port 443 only when the MCP server is published
MAIL='["CHANGE-mail"]'      # who is told when the machine stops: one address or more
```

## 3. Preview: it creates nothing

```bash
az deployment group what-if --resource-group "$GROUP" \
  --template-file deploy/azure/sentinel-vm.bicep \
  --parameters vmName=CHANGE-vm-name adminPublicKey="$(cat ~/.ssh/CHANGE-key-name.pub)" \
               identityId="$IDENTITY" allowedHttpsSources="$OFFICE" alertEmails="$MAIL"
```

It must list resources to create only, none to change or delete. Read it before you go on.

## 4. Create

```bash
az deployment group create --resource-group "$GROUP" \
  --template-file deploy/azure/sentinel-vm.bicep \
  --parameters vmName=CHANGE-vm-name adminPublicKey="$(cat ~/.ssh/CHANGE-key-name.pub)" \
               identityId="$IDENTITY" allowedHttpsSources="$OFFICE" alertEmails="$MAIL" \
  --query properties.outputs
```

## 5. Terminal on the machine

Azure portal → `CHANGE-vm-name` → **Connect** → **Bastion** → user `sentinel`, **SSH private key from local file**.

For a team: add `entraLogin=true` to steps 3 and 4, then give each person a login role on the machine
([docs/azure/machine.md](../../docs/azure/machine.md#sign-in-with-a-microsoft-entra-id-account)). Write here who has which role.

## 6. Install

On the machine, follow [docs/install.md](../../docs/install.md), then [docs/azure/connect.md](../../docs/azure/connect.md).

The id of a workspace, from your computer:

```bash
az monitor log-analytics workspace show --subscription "CHANGE-app-subscription" \
  -g CHANGE-workspace-group -n CHANGE-workspace-prod --query customerId -o tsv
```

`/etc/intrusion-sentinel/azure.env`, production:

```bash
ApiKeys__Hash=CHANGE-fingerprint-of-the-key
Azure__WorkspaceId=CHANGE-workspace-id-prod
Azure__Name=CHANGE-name production
Azure__ManagedIdentityClientId=CHANGE-client-id
```

`/etc/intrusion-sentinel/azure.d/staging.env`, staging:

```bash
ApiKeys__Hash=CHANGE-fingerprint-of-another-key
Azure__WorkspaceId=CHANGE-workspace-id-staging
Azure__Name=CHANGE-name staging
Azure__ManagedIdentityClientId=CHANGE-client-id
Urls=http://127.0.0.1:8473
```

Add the approved hosts after the first `azure check`, comparing them with a clean copy of the configuration.

Two more commands on the machine, when the organisation asks for them:

```bash
sudo xrc-page entra          # people sign in to the monitoring page with Microsoft Entra ID (xrc-page entra off to go back)
sudo xrc-perimeter on        # the Azure-only mode: nothing is sent outside Microsoft's services (xrc-perimeter status, off)
```

Both are in [docs/azure/connect.md](../../docs/azure/connect.md). The first needs an application registered in Entra ID and the role
Reader on the machine for its identity; the second needs the alerts on Teams, and the permission
`ThreatIntelligence.Read.All` of Microsoft Graph for the identity.

## To remember

- Connect the MCP server first to the assistant on your own computers. Connect it to the application it watches only
  with the key that reads the Azure logs, never with the main key of the machine.
- When SQL audit was switched on a short time ago, every database access looks new for some days.
- Telegram messages hold host names, accounts and IP addresses: tell your data protection officer.
