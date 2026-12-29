# A machine on Azure for Intrusion Sentinel

To [watch an application on Azure](azure.md), Intrusion Sentinel needs a small Linux machine. This page creates it on
Azure with one template, [`deploy/azure/sentinel-vm.bicep`](https://github.com/agent-engineering-studio/intrusion-sentinel/blob/main/deploy/azure/sentinel-vm.bicep).

> **Experimental.** The template was tried on one real subscription: the creation, the alert by e-mail and a terminal
> through Azure Bastion with an SSH key. Step 2 shows what it would create **before** it creates anything: read that list
> first.

All the values below are **examples**. Replace every `CHANGE` with yours.

## What it creates

| Resource | Why |
|---|---|
| A virtual machine, Ubuntu 24.04, 2 vCPU and 4 GB of memory | Runs Intrusion Sentinel. It signs in with SSH keys only, no password |
| A network of its own | Nothing else lives next to the machine |
| A firewall (network security group) | HTTPS only from the addresses you list. SSH only from inside the machine's network, and from the networks you connect to it later: never from the internet. Going out: only web and clock |
| A fixed public address | For going out, and for the address Claude will call |
| An alert by e-mail (optional) | Tells you when the machine stops: from then on nobody watches the logs |

The template gives **no permission** to anyone. The permission to read the logs is given by a person:
[Connect Azure, step 3](azure.md#3-give-it-permission-to-read).

**Where to put it.** In a resource group of its own, in a subscription **other than the one you watch**: whoever takes
control of the watched subscription must not be able to switch off the watch.

## Before you start

- A resource group for the machine, where you have the role **Contributor**.
- The [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli), signed in with `az login`.
- This repository on your computer, for the template.
- An SSH key pair for the machine. Give it a passphrase, and never send the private key to anyone. You will only choose
  its file in the Azure portal, in step 4, to open a terminal:

  ```bash
  ssh-keygen -t ed25519 -f ~/.ssh/sentinel-vm
  ```

- **Optional:** a user-assigned managed identity that already has the role *Log Analytics Data Reader* on your workspace.
  Without it the machine gets an identity of its own, and you give the role to that one after step 3.

Keep your real names and values out of git: copy the templates in `private/templates/` of the repository into `private/`,
which git ignores, and fill them in there. `private/README.md` says how.

## 1. Write the values

```bash
GROUP=CHANGE-group                       # the resource group of the machine
IDENTITY=$(az identity show --resource-group CHANGE-group --name CHANGE-identity --query id --output tsv)
OFFICE='["198.51.100.25/32"]'            # example: who may call port 443. '[]' means nobody
MAIL='["security@example.com"]'          # who is told when the machine stops: one address or more
```

Without your own identity, leave out `IDENTITY` and the line `identityId=` in the next two steps.

`OFFICE` is your office's or your VPN's public address. Start with `'[]'` if you do not know it yet: you can run step 3
again later with the right value.

## 2. Look at what it would create

```bash
az deployment group what-if --resource-group "$GROUP" \
  --template-file deploy/azure/sentinel-vm.bicep \
  --parameters vmName=sentinel-01 adminPublicKey="$(cat ~/.ssh/sentinel-vm.pub)" \
               identityId="$IDENTITY" allowedHttpsSources="$OFFICE" alertEmails="$MAIL"
```

It changes nothing. Expect seven resources to create, five without `alertEmails`, and none to change or delete. If it lists
anything you did not expect, stop.

## 3. Create it

The same command, with `create` in place of `what-if`:

```bash
az deployment group create --resource-group "$GROUP" \
  --template-file deploy/azure/sentinel-vm.bicep \
  --parameters vmName=sentinel-01 adminPublicKey="$(cat ~/.ssh/sentinel-vm.pub)" \
               identityId="$IDENTITY" allowedHttpsSources="$OFFICE" alertEmails="$MAIL" \
  --query properties.outputs
```

It prints the machine's **public address**. Azure sends an e-mail to every address of the alert, to confirm it.

| Setting | Default | Meaning |
|---|---|---|
| `vmName` | `sentinel-01` | Name of the machine |
| `adminPublicKey` | — | Your SSH **public** key. Required |
| `identityId` | — | Your own identity. Empty: the machine gets one |
| `allowedHttpsSources` | nobody | Who may reach port 443 |
| `alertEmails` | nobody | Who is told when the machine stops: a list of e-mail addresses, like `'["a@example.com","b@example.com"]'` |
| `entraLogin` | `false` | `true`: people sign in with their Microsoft Entra ID account. See [step 4](#4-open-a-terminal-on-the-machine) |
| `vmSize` | `Standard_B2s` | Take a size with 8 GB if you add Suricata |
| `adminUsername` | `sentinel` | The administrator on the machine |
| `addressPrefix` | `10.90.0.0/24` | The machine's network. Change it if you already use this range |
| `osDiskSizeGb` | 64 | Size of the disk |

## 4. Open a terminal on the machine

SSH is closed to the internet. Use **Azure Bastion** from the Azure portal: the machine → **Connect** → **Bastion** →
user `sentinel`, **SSH private key from local file** → your `~/.ssh/sentinel-vm`.

The free tier, *Bastion Developer*, is enough to start. Microsoft describes it for development and test: it allows one
connection at a time and **cannot copy files**. So the machine downloads the package itself, in the next step. For more
people or for file copy, choose the *Basic* tier or higher.

### Sign in with a Microsoft Entra ID account

With the SSH key, only who holds the key file gets in. For a team, let each person sign in with their own account instead:
nobody shares a key, your organisation's sign-in rules apply, and you take the access away by removing a role.

> Tried on one real subscription, with the free tier of Bastion (*Bastion Developer*).

1. Run steps 2 and 3 again with `entraLogin=true` added to the parameters. On a machine that already exists, step 2 must
   list **one resource to create** (the extension `AADSSHLoginForLinux`) and **one to change** (the machine, which gets a
   system-assigned identity next to yours). If it lists anything else, stop.
2. A person gives each colleague one of two roles **on the machine**: *Virtual Machine Administrator Login* (may use
   `sudo`) or *Virtual Machine User Login* (may not). The template gives no role to anyone.

   ```bash
   VM=$(az vm show --resource-group "$GROUP" --name sentinel-01 --query id --output tsv)
   az role assignment create --assignee colleague@example.com \
     --role "Virtual Machine Administrator Login" --scope "$VM"
   ```

3. In Bastion, choose **Microsoft Entra ID** as the authentication type. If the page still says that the role is missing,
   sign out of the Azure portal and in again: it shows the roles you had when you signed in. Do not press **Configure
   Entra ID** there: it tries to give the role with your own account.

Who has the administrator role can stop the watch: give it to few people. Keep the SSH key in a safe place, for the day
the sign-in with the account does not work.

With `entraLogin` the machine has **two identities**. Intrusion Sentinel must read the logs with yours: the setting
`Azure__ManagedIdentityClientId` of step 5 is then required, not optional.

If Bastion cannot connect, see Microsoft's
[troubleshooting page](https://learn.microsoft.com/troubleshoot/azure/bastion/troubleshoot-connection-blocked-ports).

## 5. Install Intrusion Sentinel

On the machine, follow [Install](install.md): the package comes from GitHub, and the firewall lets the machine reach it.
Then follow [Connect Azure](azure.md) from step 4.

With your own identity, add its **client id** to the settings of step 4, so that the machine signs in as that one:

```bash
az identity show --resource-group CHANGE-group --name CHANGE-identity --query clientId --output tsv
```

```bash
Azure__ManagedIdentityClientId=CHANGE-the-client-id
```

## 6. Give the machine a name and a certificate

Claude needs an `https` address. Point a DNS name, for example `sentinel.example.com`, to the public address of step 3.

The usual free certificate, checked over the web, **does not work here**: the certificate authority cannot reach a
machine that is closed to the internet. Use a certificate checked through the **DNS**, or one from your organisation.

## What stays open

- **The machine itself.** Keep it updated, and let only a few people into its resource group: whoever can change the
  machine can stop the watch.
- **Addresses shared with others.** If you allow the outgoing addresses of an Azure service in `allowedHttpsSources`,
  check that they are yours alone. Many Azure services share them with other customers: then the key is the only lock.
- **The alert watches the machine, not the program.** It does not fire if only Intrusion Sentinel stops: for that, ask
  Claude now and then whether every source is being watched. Try the alert once: stop the machine from the portal and wait
  for the e-mail. This has not been tried yet.
- **The cost.** The machine, its disk and its public address are billed every hour, also when nothing happens.

## Removing it

Delete the resources the template created, or the whole resource group if it holds nothing else. Remove the role you
gave to the machine's identity too.

## Sources

[Bastion tiers](https://learn.microsoft.com/azure/bastion/bastion-sku-comparison) ·
[Sign in to a Linux machine with Microsoft Entra ID](https://learn.microsoft.com/entra/identity/devices/howto-vm-sign-in-azure-ad-linux) ·
[Going out from a virtual network](https://learn.microsoft.com/azure/virtual-network/ip-services/default-outbound-access) ·
[Alert when a machine stops](https://learn.microsoft.com/azure/azure-monitor/vm/tutorial-monitor-vm-alert-availability)
