# A machine on Azure for Intrusion Sentinel

To [watch an application on Azure](connect.md), Intrusion Sentinel needs a small Linux machine. This page creates it on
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
| A private way in (optional, `privateLink`) | An internal load balancer and a Private Link service, so that an application in another network of yours reaches port 443 with nothing open to the internet: see [A private way in](#a-private-way-in) |

The template gives **no permission** to anyone. The permission to read the logs is given by a person:
[Connect Azure, step 3](connect.md#3-give-it-permission-to-read).

How the machine is closed, door by door, and how an application of yours reaches it without a port open to the
internet: [Protecting the machine](architecture.md).

**Where to put it.** In a resource group of its own, in a subscription **other than the one you watch**: whoever takes
control of the watched subscription must not be able to switch off the watch.

## The machine in detail

Everything below is what the template writes. Nothing is left to a default you cannot see.

| Part | Value | Why |
|---|---|---|
| System | Ubuntu Server 24.04 LTS, Canonical's image, latest version at creation | The system the package is built and tried on |
| Size | `Standard_B2s`: 2 vCPU, 4 GB of memory, burstable | Enough for the watch of Azure and for the guardians of the machine itself, except Suricata: on 4 GB the install leaves it out and says so. For Suricata take a size with 8 GB (`vmSize`) |
| System disk | 64 GB, Standard SSD, locally redundant, deleted with the machine | Room for the system, the package and the logs of the machine itself. Change it with `osDiskSizeGb` |
| Start-up protection | Trusted Launch, with Secure Boot and a virtual TPM | The system that starts is the one that was installed |
| Boot diagnostics | On, in Azure's own storage | To see why a machine does not start, without opening a port |
| Administrator | `sentinel`, SSH key only: password sign-in is disabled | There is no password to guess |
| Network | Its own virtual network, `10.90.0.0/24`, one subnet, with Azure's default way out switched off | Nothing else lives next to the machine, and it goes out only by its own address |
| Private address | Given by Azure in that range, the first free one (`10.90.0.4` on a new network) | |
| Public address | One IPv4, static, Standard tier | It does not change at a restart, so a firewall elsewhere can name it |
| Identity | Yours (user-assigned) if you give `identityId`, otherwise one of the machine's own. With `entraLogin`, both | It is what reads the logs: no key is stored on the machine |
| Region | The resource group's, unless you give `location` | |

**The firewall (network security group).** These are all the rules the template adds. Azure's own default rules still apply
under them: traffic inside the virtual network is let through, and everything that comes from the internet is refused.

| Direction | Rule | Lets through |
|---|---|---|
| In | `AllowHttpsFromApprovedSources`, only if you give `allowedHttpsSources` | TCP 443 from the addresses you listed, and no other |
| In | none for SSH | Port 22 is never open to the internet. A terminal comes through Azure Bastion |
| Out | `AllowWebOut` | TCP 80 and 443 to the internet: Microsoft Entra ID, the Log Analytics API, Teams, the package repositories, GitHub |
| Out | `AllowClockOut` | UDP 123 to the internet: the clock |
| Out | `DenyOtherInternetOut` | Refuses everything else towards the internet |

**The alert when the machine stops**, only if you give `alertEmails`: Azure reads the machine's availability every minute
and writes to the addresses when it stays under 1 for five minutes. It is of severity 1, and it also fires for a few
minutes when the machine is created or restarted on purpose: the second e-mail, "Resolved", follows by itself.

**What it costs.** The machine, its disk and its public address are billed by the hour, also when nothing happens. Azure
Bastion's free tier and the alert add nothing. The logs are read where they already are: no copy is made.

## Who signs in, and how

Five different things are called "access" on this machine. Each has its own way and its own owner.

| Who or what | Signs in to | How | Who gives the access |
|---|---|---|---|
| A person, for a terminal | The machine | **Azure Bastion** from the Azure portal: no SSH port is open. Either with the SSH key of the administrator `sentinel`, or, with `entraLogin=true`, with their own Microsoft Entra ID account | With Entra ID: whoever may assign roles on the machine. With the key: whoever holds the key file |
| The machine | Your logs in Azure | Its **managed identity**. No password and no key on the disk: Azure gives it a token | Whoever may assign roles on the Log Analytics workspace: *Log Analytics Data Reader* |
| An AI agent (Claude) | Intrusion Sentinel's MCP server | A **key** in the header `X-API-Key`. The machine keeps only its fingerprint | Whoever installed: the key is made at install |
| A person, for the page | The monitoring page | Nothing is shown before signing in. Either a user name and a password kept on the machine (accounts made with `sudo xrc-page`), or their own Microsoft Entra ID account ([how](connect.md#signing-in-to-the-page-with-microsoft-entra-id)) | With the password: whoever is on the machine. With Entra ID: whoever may assign roles on the machine (*Virtual Machine Administrator Login* makes an administrator of the page) |
| Intrusion Sentinel | Your Teams channel | The secret address of a Teams workflow | Whoever made the workflow in Teams |

### A terminal with a Microsoft Entra ID account

This is the way to choose for a team. Each person uses their own account, with the second factor and the rules of your
organisation, and you take the access away by removing a role. It needs three things, and the template does the first:

1. **On the machine**: Microsoft's extension `AADSSHLoginForLinux` and a system-assigned identity, which the extension
   needs. `entraLogin=true` adds both.
2. **A role on the machine** for each person, given by someone who may assign roles (an *Owner*, a *User Access
   Administrator* or a *Role Based Access Control Administrator* of the resource group). A *Contributor* can create the
   machine but **cannot** give roles on it: ask before you start, or the machine will exist and nobody will enter.

   | Role | What the person may do on the machine |
   |---|---|
   | *Virtual Machine Administrator Login* | Sign in and use `sudo`: install, change settings, stop the watch |
   | *Virtual Machine User Login* | Sign in without `sudo`: look, change nothing |

3. **To see the machine in the portal**, each person also needs at least the role *Reader* on the machine and on its
   network card, or on the resource group. Without it Bastion refuses the connection.

A person who signs in this way is not `sentinel`: the prompt shows their own account. Their first shell is a plain
`sh`: type `bash` for the usual one. Reading the services' logs needs `sudo` (`sudo journalctl …`).

### A terminal with the SSH key

Keep it as the way in for the day Entra ID does not answer, in a safe place, with a passphrase. In Bastion choose
**SSH Private Key from Local File**, user `sentinel`. Whoever holds the key file is an administrator, and nothing says
who used it: do not hand it around.

### Which Bastion

| Tier | Cost | What it gives |
|---|---|---|
| *Developer* | Free | One connection at a time, in the browser, with the key or with Entra ID. No file copy. Microsoft describes it for development and test |
| *Basic* and above | By the hour | Its own subnet and public address, more connections, and from *Standard* the copy of files |

In the portal the page **Connect → Bastion** proposes the paid *Premium* tier first and asks for more address space:
choose *Developer* and leave the address space as it is.

In Bastion's terminal, pasting a long line can lose or repeat characters. Paste one line at a time, and for a secret
prefer a command that asks for it hidden.

### The machine's identity, and why there can be two

The identity is what signs in to Azure to read the logs. With your own identity (`identityId`) you give the role on the
workspace **before** the machine exists, and the same identity can serve a second machine. With `entraLogin=true` the
machine also gets a system-assigned identity, because the sign-in extension works only with that one. Intrusion Sentinel
must then be told which identity to use, with its **client id** (`Azure__ManagedIdentityClientId`): otherwise it would ask
for a token as the other one, which has no role, and every source would fail.

## Before you start

- A resource group for the machine, where you have the role **Contributor**.
- **Someone who may assign roles** in that resource group and on your Log Analytics workspace, if it is not you. A
  *Contributor* cannot. They are needed twice: to let the machine read the logs, and to let people sign in with their
  Microsoft Entra ID account ([who signs in, and how](#who-signs-in-and-how)). Ask them before you create the machine.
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
| `allowedHttpsSources` | nobody | Who may reach port 443, and only that port. The monitoring page listens on port 8471, and the template has no parameter and no rule for it: choose one of the [ways in for the page](architecture.md#the-page-from-outside-the-office) |
| `privateLink` | `false` | `true`: create the machine's side of Azure Private Link for port 443. See [A private way in](#a-private-way-in) |
| `privateLinkPrefix` | `10.90.1.0/27` | With `privateLink`: the address range of the private way, added to the machine's network. It must not overlap `addressPrefix` or a network you connect |
| `alertEmails` | nobody | Who is told when the machine stops: a list of e-mail addresses, like `'["a@example.com","b@example.com"]'` |
| `entraLogin` | `false` | `true`: people sign in with their Microsoft Entra ID account. See [step 4](#4-open-a-terminal-on-the-machine) |
| `vmSize` | `Standard_B2s` | 4 GB: every guardian of the default set but Suricata. Take a size with 8 GB to have Suricata too |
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

On the machine, follow [Install](../install.md): the package comes from GitHub, and the firewall lets the machine reach it.
Then follow [Connect Azure](connect.md) from step 4.

With your own identity, add its **client id** to the settings of step 4, so that the machine signs in as that one:

```bash
az identity show --resource-group CHANGE-group --name CHANGE-identity --query clientId --output tsv
```

```bash
Azure__ManagedIdentityClientId=CHANGE-the-client-id
```

If your organisation must be able to say that nothing leaves Microsoft's services, turn the
[Azure-only mode](connect.md#azure-only-mode-nothing-leaves-microsofts-services) on once the alerts are on Teams:
`sudo xrc-perimeter on`.

The machine made by the template has no web site of its own, so nothing answers on port 443 until you ask the install
to publish the MCP server, and say who may call it:

```bash
sudo MCP_ALLOW="203.0.113.10" ./install.sh       # example: the public address of your office
```

Only those addresses reach it, it serves only what an AI agent calls (the MCP server, the API, the agent-to-agent
endpoint and its card; not the monitoring page), and every call still needs its key. They must also be in
`allowedHttpsSources`, or come through the private way below. `sudo MCP_ALLOW=none ./install.sh` takes the site away.

## A private way in

> **Not tried yet on a real subscription.** The template compiles and its text is checked by tests; no person has run
> this part. Look at what it would do (step 2) before you create anything.

For an application of yours, in another network on Azure, that must call the MCP server without any port open to the
internet. Why and how it works: [Protecting the machine](architecture.md#a-private-way-in-for-an-application).

1. **Look, then create**, as in steps 2 and 3, adding `privateLink=true`. On a machine that already exists, the preview
   must show the network and the network card **modified**, a load balancer and a Private Link service **created**, and
   nothing about the machine itself. If it shows the machine replaced, stop. Stop also if it shows a subnet or an
   address range **removed**: the template writes the network whole, and a subnet you added by hand (Azure Bastion's,
   for example) is not in it.
2. **Read the outputs** of the deployment:

   | Output | What it is for |
   |---|---|
   | `privateLinkServiceId` | What the application's owner gives to their private endpoint |
   | `privateLinkAlias` | The same service, by another name |
   | `privateLinkRange` | The addresses the calls arrive from: give it to the install |

3. **Publish the MCP server for that range**, on the machine: `sudo MCP_ALLOW="10.90.1.0/27" ./install.sh`.
4. **Give the application a key that only reads**, never the main key: `sudo ./install.sh --read-key my-platform`.
5. **Approve the connection.** When the application's owner creates the private endpoint, its request waits: in the
   portal, **Private Link service → Private endpoint connections → Approve**. The template approves nobody, and only who
   has a role on the service can find it. Refuse a request you do not know. One case does not wait: Azure approves at
   once an endpoint made by someone who already holds the right to approve on the service, so give that right to few.

The template adds no public address, no rule in the firewall and no role. The machine still goes out through its own
public address.

**Taking it away.** Turning `privateLink` off does not delete what was created, and the deployment fails while they
still use the range. By hand, in this order: delete the Private Link service; take the machine's network card out of the
load balancer's back-end pool; delete the load balancer; then deploy again with `privateLink=false`, and publish the
MCP server for other addresses or remove it (`MCP_ALLOW=none`). This order was not tried either.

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
[Azure Private Link service](https://learn.microsoft.com/azure/private-link/private-link-service-overview) ·
[Alert when a machine stops](https://learn.microsoft.com/azure/azure-monitor/vm/tutorial-monitor-vm-alert-availability)
