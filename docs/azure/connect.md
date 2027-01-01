# Connect Azure

Intrusion Sentinel can also watch an application that runs on **Azure**: it reads its logs every minute, sends a message
to your phone when it recognises something serious, and lets Claude ask what happened.

> **Experimental.** The connection and the reading of Application Insights work on a real Azure workspace. The other three
> sources are tested only with invented data: see [how it is tested](#how-it-is-tested). Run
> [`azure check`](#5-check-the-connection) on yours first, and keep the alerts you already have in Azure.

It only **reads**. It cannot change, block or switch off anything in Azure: a person does that.

## The setup: sign in, start it, answer

Most of what follows on this page, a program does for you. On your computer, with the
[Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli) and a copy of this repository:

```bash
az login
deploy/azure/setup.sh
```

It asks Azure, not you: which subscriptions you can read, which workspaces hold logs, which host names your resources
have, what your sign-in may do. It asks you only for decisions, and never tells you to run a command or to edit a file.

| It asks | It does |
|---|---|
| Which workspaces hold the logs of the application: one, or several such as `2,5` | Finds every workspace you can read, in every subscription. One workspace is one watch, with its own approved hosts and its own key: [more than one workspace](#more-than-one-workspace) |
| On which machine: one from the list of those that exist, or a new one. Only for a new one, its subscription, group and name | Shows what would be created, the resource group too, and creates it only after your yes. A machine that exists is kept |
| How the messages should call each application, only for a workspace the machine does not watch yet | Proposes the workspace's name: Enter takes it |
| Who may sign in to the machine, as administrator or not | Gives those roles if you may. If you may not, it goes on and writes them in one request |
| Nothing | Installs Intrusion Sentinel on the machine, through Azure's own agent: no port is opened and you open no terminal |
| To store two keys, which it shows once | Makes them on your computer and sends the machine only their fingerprints |
| Whether to approve the hosts it found | Reads the hosts your application called and the host names of your resources, and places each: see below |
| The address of your Teams channel, typed hidden | Sends it to the machine as a protected parameter, never on a command line |
| Nothing | Starts each watch, checks that the setup is whole, and sends a test message to the alert channel |

**The approved hosts are found, not typed.** The setup shows the hosts the application called in the last day in groups:

- **Yours**: exactly the host name that Azure itself gave to one of your resources, with the resource and its group. A
  resource created in the last 30 days is marked **new**.
- **Microsoft's platform**: its sign-in and management hosts, three fixed names. They serve every organisation, an
  attacker's too: once approved, a call to them is no longer reported.
- **Names someone chose** on one of your resources, such as a custom domain of a web app. Whoever may change the resource
  may add one, and Azure does not say when: not proposed.
- **Not placed**: in no subscription you can read. Perhaps in one you cannot see, perhaps not yours. Not proposed: you
  name the ones you know. A call to an address in numbers, or to a name that is not a host name, is listed here too.
- **Internal addresses**: never proposed. Approving one switches its watch off.

It proposes the first two and approves nothing before your yes. What was approved before stays: the setup adds, it does
not remove. "Yours" means the same name, character by character: a
name that resembles one of yours, or ends like one, is not placed. And being found is not being approved: an attacker
inside your subscription can create a resource too, so read the list, and look twice at what is new.

**What your sign-in may not do**, the setup does not attempt. A *Contributor* can create the machine but cannot give
roles. The setup reads that before it needs it, finishes everything else, and writes one file,
`sentinel-request-for-administrator.txt`, with every command an administrator has to run, the names filled in. When that
is done, start the setup again: it finds what exists and finishes what is left.

**Nothing happens without a yes.** The setup asks before it creates the machine, before it works on a machine that
exists, before it installs or upgrades, and before it gives or requests roles, which it lists first, one by one, with
the resource each is on. *Reader* is asked on the whole resource group of the machine, because Bastion needs it to show
the machine: the people you name then see every resource in that group.

**Run it again** whenever you like: after the administrator gave the roles, when the application calls new hosts, to set
the alert channel later, or to see whether everything is still on. It creates nothing twice.

On the machine, `sudo xrc-check` says at any time whether the setup is whole, and for each part that is off, why and
what fixes it. Every install ends with it.

> **Not tried yet on a real subscription.** The setup is tried against a stand-in for the Azure command line, which
> shows what it asks and in which order, not that Azure answers so. Three points come from Microsoft's documentation and
> are not confirmed: the properties that hold the host names of each kind of resource (13 kinds are read; a host of
> another kind is shown as not placed), the permission check, and the protected parameter that carries the Teams address.
> Creating a new machine through the setup is not covered by its tests either. The first run on a real subscription is the test: read each step.

The rest of this page is the same setup **by hand**, step by step, for who wants to see every setting.

## What it notices

| It warns when | Level | It needs |
|---|---|---|
| The application calls a host you did not approve (a hijacked AI endpoint) | Critical | Application Insights |
| The application calls an internal or cloud metadata address | High | Application Insights |
| The application calls an approved host without encryption | Medium | Application Insights |
| The application uses a database server you did not approve | High | Application Insights, `ApprovedDatabases` |
| The configuration is changed too many times in an hour | High | Application Insights, `ChangeOperations` |
| Defender for Cloud raises a serious alert | as in Defender | Defender, exported to the workspace |
| Someone signs in to the database with a new combination of account, address and program, from a network that account did not use before and that you did not name as yours | High | SQL auditing |
| SQL injection reaches the application through the web firewall | Critical | WAF on Application Gateway |
| The web firewall blocks many SQL injection attempts | Medium | WAF on Application Gateway |
| Logins to a database server are refused more than 10 times in an hour | High; Critical when one of those addresses also got in | SQL auditing |
| From one place, more than 20 requests are refused by protected functions (401, 403), on at least 5 different addresses of the application | Medium; High when the same functions answered that place. Where the address is hidden, High only when the refusals are more than the answers | Application Insights |
| Requests carry a form of SQL injection in their address: three from one place, or one that was answered, got a server error, or was made to wait | Low; Medium when answered or with a server error; High when a form that makes the database wait took more than 5 seconds | Application Insights |
| A log can no longer be read, stops arriving, or is too big to read completely | High | nothing more |

The last three before that line report **attempts**: what somebody tried, not what they obtained. They are the early
warning, and on some applications they are everyday noise. Each can be switched off by name (`Azure:DisabledRules`), and
a place that is yours, such as the office that tests, can be named (`Azure:KnownPlaces`). Name it by its address. A
country and a city are everyone there, an attacker too: such a place is still reported when something answered it.

### A database login from a new origin: what is said and what is not

The message has **one line for each account**: its new addresses, the database servers and the program, and what to do.

```text
AZURE · shop
Database login from a new origin
- DbAdmin: 2 new addresses (198[.]51[.]100[.]43, 203[.]0[.]113[.]17), on 2 servers (sql-a, sql-b), program Core (a name the client chose) (last 2026-12-28 10:09 UTC)
To do: ask the account's owner whether they know the address and the program. If the origin is yours, a person approves it on the machine: sudo /opt/intrusion-sentinel/IntrusionSentinel.Server azure origins add <address>
```

An application in the cloud leaves through addresses that the cloud gives it and changes. So that its own account is
not an alarm every few days, a login is **not said in a message** in two cases:

| The origin is known because | How the watch knows |
|---|---|
| The **same account** logged in from another address of the same small network (256 addresses), first at least 7 days before and on two days or more | From the logs. What one account did makes nothing known for another account. A network used for the first time this week is not known yet: the first login of someone who took an account is reported, and so are the addresses beside it |
| **You named** the address or the network as yours | `Azure:KnownSqlOrigins`, set on the machine by a person |

Such a login is never dropped: it is in the report and in the answers to an AI agent, with `known` (`same-network` or
`approved`). An approved address used by an account that never came from that network is marked `firstUse`.

**"It is an address of Azure" is never a reason to stay silent**: an attacker rents one there too. That is why the
network is small, why it counts by account, and why a network wider than /16 is refused.

To name an origin as yours, on the machine:

```bash
sudo /opt/intrusion-sentinel/IntrusionSentinel.Server azure origins add 203.0.113.17 198.51.100.0/24
sudo /opt/intrusion-sentinel/IntrusionSentinel.Server azure origins list
sudo systemctl restart intrusion-sentinel-azure     # the watch reads them at its next start
```

An address can be copied from a message as it is, with its dots in brackets. For a watch with a name add
`--instance <name>`, and restart `intrusion-sentinel-azure@<name>`. No AI agent and no key can change this list: only a
person, as root on the machine or through the guided setup, which reaches the machine with the person's own rights in
Azure. Whoever may run commands on the machine in Azure can change it, as for the approved hosts.

**The first seven days of a server's logs.** When a database server starts to send its audit logs, the watch has
nothing to compare a login with: every account, from every address, is a new origin. For 7 days from the server's
oldest audit record, a login from a new origin is kept in the report and in the answers to an AI agent, with
`learning` (the last day of it) and the level Medium, and is **not said alone**. One summary a day says how many:

```text
AZURE · shop
Database logins: the first days of the logs
- 40 account(s) (36 applications' identities) from 15 address(es), on 2 server(s), seen for the first time
- Accounts with a name: DbAdmin (203[.]0[.]113[.]1); anna[@]example[.]com (203[.]0[.]113[.]0); app_shop (203[.]0[.]113[.]2)
- Applications' identities with the most addresses: 11111111-...[@]99999999-... (198[.]51[.]100[.]7, 203[.]0[.]113[.]4, +3) and 33 more, all in the report
- The learning ends: sql-a 2027-01-01, sql-b 2027-01-02
To do: the logs of these servers are younger than 7 days, so there is nothing to compare with and every login is new. None of these is checked: look at the accounts and the addresses NOW, because an origin seen in these days counts as the account's own afterwards and will not be said again. ...
```

An account that is not an application's own identity is named with its addresses, so a person's login is never only
a number; the names that do not fit one summary follow in the next, minutes later. The form of an application's
identity proves nothing by itself: the ones that come from the most addresses are shown. **None of these logins is
known to be yours**, and two things follow:

- a stranger who logs in during those days is in the summary, not in a message of their own;
- **what is seen in those days becomes the baseline.** An address used on two days of the learning is, a week later,
  one the account "used before", and the addresses beside it are no longer said. Read the summaries of the first week.

Refused logins, and refused logins that then got in, are said at once as always. The learning ends by itself. A gap
in the logs does not start it again: at every reading the watch asks which servers the audit logs show and remembers
the oldest record it ever saw of each, whether or not anybody new logged in. A login of the learning days that comes
again after them, as new, is said like any other. A server that already has older logs when this version is installed
is not learning. One limit: a server with no audit record at all in the 31 days before the watch first reads it
cannot be told from a new one, so its first login starts 7 days of learning. Nothing an AI agent can call starts,
lengthens or ends it. When a watch holds more than 1000 such logins, the learning ones make room first, and the
source is reported as incomplete.

The guided setup (`deploy/azure/setup.sh`) proposes them for you. It reads the addresses your resources leave from and
shows them in two groups, each asked apart, and approves nothing before a yes:

- **Yours alone**: the public addresses of your subscriptions, such as a NAT gateway, a firewall or a machine.
- **Shared with other customers of Azure**: the addresses Azure gives to your web apps and container apps to go out.
  Other customers on the same servers leave from them too, so approving them also silences a login of theirs to your
  database. Approve them only if the false alarms of your own application are worse than that.

A login that was reported stays reported: it does not turn quiet later because its own network became known. Only a
person's approval lowers it. And if someone was already in during the days before, their network counts as known:
during an investigation, end that period at a date you trust (`Azure:SqlKnownUntil`).

**Not yet read from a real workspace.** These three rules are tested on Microsoft's query engine with rows written by
hand in the documented columns. Until a person has run them on real logs, a rule that reports nothing proves little: in
particular, it is not verified that a login stopped by the database server's firewall is written in the audit as failed.

**The place of a request.** Application Insights usually hides the address of who calls. Then the place is the country
and the city it writes instead: two attackers in one city are one place, and the message says that the address is hidden.
The address is in the log of the gateway or of the web server, if you send it to a workspace.

Where the address is hidden, expect this rule to speak about your own users: when a session expires, an application
asks several protected functions at once, and a city of users can pass the threshold. That message has the level Medium
and says that the place is a city. Raise `Azure:RefusedRequests`, or switch the rule off, if it is noise for you.

A place is what the log says, not proof. Some servers take the address from a header that the caller writes: who knows
it can look like another place at each request and stay under the threshold. It is not verified which address
Application Insights records behind your gateway.

Every signal sends a message, the Low ones too: a scanner that tries three addresses with `'--` makes one line.

**What it does not see:**

- requests for pages that do not exist (404): scanners make thousands, and they reach nothing;
- who is behind a place, when the log hides the address;
- an injection that is not in the address of the request: in its body, in a header, in a cookie;
- an exploration that changes only what follows the `?` of an address: the different addresses are counted by their path;

- a change made directly in the database, until the application calls the new address;
- calls that the application does not record, or that [sampling](#1-send-the-logs-to-one-workspace) leaves out;
- one server or application that stops sending logs while another in the same workspace goes on;
- API Management logs and the web firewall of Front Door: this version does not read them.

Azure delivers logs some minutes late, usually 3 to 10. The warning arrives after that: it does not stop an attack in
progress.

## 1. Send the logs to one workspace

Everything is read from one **Log Analytics workspace**. Turn on only the sources you have.

| Source | What to do in the Azure portal |
|---|---|
| `app-insights` | Application Insights → **Properties**: it must be linked to this workspace |
| `defender` | Defender for Cloud → **Environment settings** → the subscription → **Continuous export** → **Log Analytics workspace** → security alerts, streaming |
| `sql-audit` | The SQL **server** → **Auditing** → on → **Log Analytics** |
| `waf` | The Application Gateway → **Diagnostic settings** → firewall log → the workspace, with destination **Resource specific** |

**Check the sampling.** To save space, Application Insights can leave out some calls, and the one that matters may be
among them. In Azure Functions, exclude them from sampling in `host.json`:

```json
{
  "logging": {
    "applicationInsights": {
      "samplingSettings": { "isEnabled": true, "excludedTypes": "Request;Dependency" }
    }
  }
}
```

If your code configures Application Insights itself (an isolated worker, an ASP.NET Core application), check its sampling
there too. More data costs more.

**Protect the workspace.** Whoever can change it can hide an attack. Keep it, if you can, in a subscription for security,
where the people and programs of the watched application cannot write.

## 2. Choose where Intrusion Sentinel runs

It runs on a Linux machine as a second service, next to the usual one, with its own key and settings. Install the package
first, with a version that includes this feature: see [Install](../install.md).

The best place is a small **Azure virtual machine outside the watched subscription**, in the same Microsoft
Entra tenant: it can sign in without any password. [A machine on Azure](machine.md) creates one with a template.
If that machine stops, nobody warns you: watch it with something else, for example an Azure Monitor alert.

## 3. Give it permission to read

It needs one role, **Log Analytics Data Reader**, on that workspace only. Do not give it Reader or Contributor on the
subscription.

Turn on the machine's identity and give it the role. The names in `CHANGE` are yours:

```bash
az vm identity assign --resource-group CHANGE-group --name CHANGE-vm
PRINCIPAL=$(az vm show --resource-group CHANGE-group --name CHANGE-vm --query identity.principalId --output tsv)

az monitor log-analytics workspace show --resource-group CHANGE-logs-group --workspace-name CHANGE-workspace \
  --query "{workspaceId: customerId, scope: id}"

az role assignment create --role "Log Analytics Data Reader" \
  --assignee-object-id "$PRINCIPAL" --assignee-principal-type ServicePrincipal \
  --scope "CHANGE-the-scope-printed-above"
```

Keep the `workspaceId`: it goes in the settings. The role can take some minutes to work.

<details>
<summary>The machine is not in Azure</summary>

Create an app registration, give **it** the role above, and add these lines to the settings of step 4. Prefer a
certificate to a secret:

```bash
Azure__Credential=environment
AZURE_TENANT_ID=CHANGE
AZURE_CLIENT_ID=CHANGE
AZURE_CLIENT_CERTIFICATE_PATH=/etc/intrusion-sentinel/azure.pem
```

The certificate must be readable by the group `intrusion-sentinel` and by nobody else (`chmod 0640`).

</details>

## 4. Write the settings

Make a new key for Claude, and keep it in your password manager. The server stores only its fingerprint:

```bash
openssl rand -hex 24                                   # the key: for Claude
read -rs KEY && printf %s "$KEY" | sha256sum; unset KEY   # paste the key: prints its fingerprint
```

Then create the file `/etc/intrusion-sentinel/azure.env`:

```bash
sudo test -e /etc/intrusion-sentinel/azure.env || \
  sudo install -m 0640 -g intrusion-sentinel /dev/null /etc/intrusion-sentinel/azure.env
sudo nano /etc/intrusion-sentinel/azure.env
```

```bash
ApiKeys__Hash=CHANGE-the-fingerprint
Azure__WorkspaceId=CHANGE-the-workspaceId
Azure__Name=My application

# Only the sources you turned on in step 1. Without these lines: all four.
Azure__Sources__0=app-insights
Azure__Sources__1=defender

# The hosts your application may call: added in step 6.
# Azure__ApprovedHosts__0=my-model.openai.azure.com

# Optional: the database servers it may use, and the API operations that change its configuration.
# Azure__ApprovedDatabases__0=my-server.database.windows.net
# Azure__ChangeOperations__0=SaveEndpoint
```

The workspace, the hosts and the names say how your application is built: keep this file on the server, not in a
repository. Every setting is in the [reference](../reference.md#azure-experimental).

## 5. Check the connection

```bash
sudo /opt/intrusion-sentinel/IntrusionSentinel.Server azure check
```

It reads each source once and sends no message:

- `ok`: the source answers;
- `EMPTY`: it answers, but there is no data. For `app-insights` and `sql-audit`, go back to step 1. For `defender` and `waf` it
  can be normal, if nothing happened in 30 days: check that their logs are sent to this workspace;
- `OFF`: rules that are not running, because a source or a list is missing;
- `FAILED`: it says why. `no token from Microsoft Entra` is the sign-in: look up the code `AADSTS…` that follows. A workspace that refuses the machine is `REFUSED`, below.
- `MISSING`: the workspace does not know the source's table or columns, so the source has never sent anything to it. Send its
  logs to the workspace (step 1), or say that the source is not expected there (below). It is said once for the source.
- `REFUSED`: the workspace refuses the machine's identity (the role of step 3). Said once for the watch: no other
  question is asked, because each would be refused.
- `SKIPPED`: a source a person said is not expected in this workspace. `PRESENT`: such a source, whose logs are in the
  workspace after all.

### What the watch cannot read, and what to ask

Two gaps look alike and are not. A workspace that **refuses the machine** needs a role. Logs that **are not in the
workspace** need a setting in Azure, and no role: asking for a permission does not bring them. On the machine:

```bash
sudo xrc-check --request
```

It asks each watch one light question for each source and writes what is missing, the same gap once with the
workspaces it concerns, who can close it and the exact thing to ask. It changes nothing and sends nothing: the text is
for you to send.

```text
What the watches of this machine cannot read (2):

1. A ROLE IS MISSING
   These workspaces refuse the machine:
     - Shop staging (watch staging, workspace id 11112222-...), read by the machine's own identity (system-assigned)
   Ask: whoever may assign roles on the workspace (Owner, or User Access Administrator).
   To do: give that identity the role "Log Analytics Data Reader" on each workspace, and nothing more. ...

2. THE ALERTS OF DEFENDER FOR CLOUD ARE NOT SENT TO THE WORKSPACE (no role is missing)
   The machine reads these workspaces, and these logs are not in them:
     - Shop (watch default, workspace id 01234567-...)
   Ask: a Security Admin or an Owner of the subscription.
   To do: in Microsoft Defender for Cloud, Environment settings, the subscription, Continuous export, ...
```

### A source that is not expected in a workspace

The audit logs of your databases may go to one workspace only; the others will never have them. Say so, and the check
stops calling it a fault:

```bash
sudo /opt/intrusion-sentinel/IntrusionSentinel.Server azure sources list
sudo /opt/intrusion-sentinel/IntrusionSentinel.Server azure sources off defender sql-audit   # add --instance <name> for a named watch
sudo /opt/intrusion-sentinel/IntrusionSentinel.Server azure sources on defender
sudo systemctl restart intrusion-sentinel-azure
```

A source that is off is not read and does not make the watch unhealthy. **Nobody watches what it would say**: the
report lists it in `sourcesOff`, the answers to an AI agent (`intrusion_cloud_alerts`, `intrusion_coverage`) say which sources are not watched by a
person's choice, and the check names them in the watch's line. If its logs reach the workspace later, the check says so. The
last source of a watch cannot be switched off: stop the watch instead. Only a person on the machine does this, or the
guided setup after an explicit yes; no AI agent and no key can.

## 6. Approve the hosts

While the list is empty, the check also prints **every host the application called in the last day**. Copy to
`Azure__ApprovedHosts__0`, `__1`, `__2`… only those you recognise.

- **Compare them with your configuration, not only with your memory.** If the attack has already started, the attacker's
  host is in that list.
- **Write whole names.** `*.openai.azure.com` is refused: anyone can create a resource with that ending.
- A day may not show everything: a host called once a month gives an alert the first time.

Run the check again. It must no longer list hosts you approved.

If you suspect that someone was already signing in to the database, add the last day you trust, so that later sign-ins are
not taken as known: `Azure__SqlKnownUntil=2026-01-31T00:00:00Z`. Once you have checked those logins, move the date forward or
remove the line: until then they are reported again every day. After 30 days the date no longer counts and the older logins
become known. The workspace must keep the logs for at least 60 days.

## 7. Start it, with the alerts on your phone

```bash
sudo xrc-alerts teams                               # once: a channel of Microsoft Teams, or: sudo xrc-alerts telegram
sudo systemctl enable --now intrusion-sentinel-azure
journalctl -u intrusion-sentinel-azure -n 20
```

`xrc-alerts teams` asks the address of a workflow of the channel: in Teams, **More options (…)** next to the channel's
name → **Workflows** → **Send webhook alerts to a channel**. With Teams the alerts stay in your Microsoft 365; with
Telegram they go to another company's service. You can set both: [the alerts](../reference.md#6-alerts-on-the-phone-telegram-optional).

The log must say `alerts on (teams)`, or the channels you set. If it says `OFF`, nobody will be warned. After every change to the settings:
`sudo systemctl restart intrusion-sentinel-azure`.

## 8. Connect Claude

**One server for everything.** You connect Claude to the machine's own MCP server, once, with the machine's key. That
server answers for the machine itself and for **every watch** set up on it: there is no server to add for each
workspace, and no key of a watch to keep for Claude.

The machine's server answers only on the machine itself. The install publishes it (see [Install](../install.md),
step 3): `https`, only from the addresses you give.

```bash
sudo MCP_ALLOW="198.51.100.25" ./install.sh     # example: your office or VPN
```

Then, on your computer, with the machine's key:

```bash
claude mcp add --transport http intrusion-sentinel \
  https://sentinel.example.com/intrusion-mcp/mcp \
  --header "X-API-Key: CHANGE-the-key"
```

Ask: *"What does this installation watch, and what happened in Azure in the last 24 hours?"* Claude has two tools for
it, both read-only:

| Tool | Answers |
|---|---|
| `intrusion_coverage` | What the installation watches: the machine with its guardians, and each watch of a cloud with its name and whether it is watching. A cloud that is not listed is **not watched** |
| `intrusion_cloud_alerts` | What every watch recognised, in one answer; `watch` gives one of them in full. A watch that stopped, never read or cannot be read is named, never left out |

Three things to know:

- **A key that reads the machine reads every watch.** The main key, the propose key and every read key
  (`--read-key`): a program you gave a read key to now sees every workspace the machine watches.
- **A watch has no address of its own any more.** Versions 0.18 and 0.19 published one path for each watch
  (`/azure-mcp/`, `/azure-mcp-<name>/`), each with its own key. The install takes those paths away from the site it
  wrote, at its first run, and keeps the addresses that may call. A watch's own service still answers on the machine
  itself, and its key still opens it there.
- **What Claude reads is what each watch wrote at its last reading**, at most a few minutes old. A watch that stopped
  is shown with the time it last wrote: its signals are of then, not of now. `sudo xrc-check` says the same on the
  machine.

If the machine **already has a site** on port 443, the install publishes nothing and prints the one block to add to
that site, for `/intrusion-mcp/`. If you added blocks for `/azure-mcp/…` to that site with version 0.18 or 0.19, remove
them by hand: the install does not touch your site.

To take a watch away for good, stop its service, remove its settings file and its folder in `/var/lib`
(`intrusion-sentinel-azure-<name>`), and run the install again: a watch that is still set up is named as stopped for
as long as it is, however long ago it last wrote.

**During an attack, connect it to a Claude on your computer, not to the application under attack.** Its list of MCP
servers may be what the attacker changes.

## More than one workspace

Each service reads **one** workspace. The [setup](#the-setup-sign-in-start-it-answer) does what follows by itself when
you choose several workspaces, or when you start it again and choose one more. By hand: for a second one, for example
your staging environment, start one more **instance** on the same machine. Give it a short name, in lowercase letters and digits: here `staging`.

1. Give the machine's identity the role of [step 3](#3-give-it-permission-to-read) on that workspace too.
2. Write its settings in `/etc/intrusion-sentinel/azure.d/staging.env`, created as in [step 4](#4-write-the-settings),
   with a **new key**, that workspace's id, a name you will recognise in the messages, and a port of its own:

   ```bash
   ApiKeys__Hash=CHANGE-the-fingerprint-of-a-new-key
   Azure__WorkspaceId=CHANGE-the-staging-workspaceId
   Azure__Name=Staging
   Urls=http://127.0.0.1:8473
   ```

   Without the line `Urls=`, written exactly like this and only once, the instance does not start, and tries again every
   30 seconds: `journalctl` shows it. Use 8473, 8474… and never a port another program uses. The
   lists of approved hosts and databases are per instance: staging usually calls other hosts than production.
3. Check it, then start it:

   ```bash
   sudo /opt/intrusion-sentinel/IntrusionSentinel.Server azure check --env-file /etc/intrusion-sentinel/azure.d/staging.env
   sudo systemctl enable --now intrusion-sentinel-azure@staging
   journalctl -u intrusion-sentinel-azure@staging -n 20
   ```

4. For Claude there is nothing to do: the machine's own server answers for this watch too, a few minutes after it
   starts ([step 8](#8-connect-claude)). Ask Claude what the installation watches: the new watch is in the list, by
   the name `staging`.

All the instances write to the same Telegram chat: `Azure__Name` says which one is speaking. Each keeps its own memory of
what it already said. An update of the package restarts the instances that are running.

The folder `azure.d` is hidden from the service that watches the machine itself. The instances are not hidden from each
other: they run as the same user and sign in to Azure as the same identity.

## On the page's map

When the machine has the monitoring page, its map shows a second layer: **where the application on Azure is tried
from**. A diamond is an attempt on the application; a round dot is still an attacker of the machine itself. Under the
map the same places are a list, the highest level first.

| A place | On the map |
|---|---|
| An address, from a refused database login or from a request whose address the log holds | At the position Azure gives for that address. It is an estimate |
| A country, a state or province and a city, where the log hides the address | On the city, when they point to one city the program knows: the larger ones of each country and the towns where the cloud providers have their data centres. A name that repeats in the country needs the state. Otherwise in the middle of the country. Dashed border |
| An address without a position, or a country the page does not know | Not on the map: in the list, with "position unknown" |

The map and the list show the place, what was tried, how many times, when, the level and the watch. They never show
what who tried chose: an account name, a program's name, a function's name, a fragment of a request. Those stay in the
answers of the watch, for who holds its key.

**On the map, less is told.** Nobody sees the map before signing in, and it is the same map for everyone who did, a
viewer or an administrator. It shows the places, but not the name you gave a watch (it shows `Azure`, or the watch's
short name), not which sources a watch cannot read (only how many), and no address inside a network. Those say
something of your organisation, not of who tries it. They are in the answers of the watch, for who holds its key. An
address of yours that is on the internet, such as the office that mistypes a password ten times, is still a place on
the map.

A country and a city are what the log says of the caller, and the position of an address is an estimate: neither is
proof of where somebody is.

**What was tried: the lines.** An application on Azure is not on this machine, so no line of its attempts ends here.
Name its regions, and the map shows a small square in the city of each one and a faint dashed line from each diamond to
the region of the part that was tried. The line joins two places: it is not the route of the traffic. The square is in
the region's city, not where the data centre is; when the machine is in the same city, the square stands beside it.

```bash
sudo /opt/intrusion-sentinel/IntrusionSentinel.Server azure regions set italynorth                       # the whole application in one region
sudo /opt/intrusion-sentinel/IntrusionSentinel.Server azure regions set italynorth:shop-web,shop-sql swedencentral:shop-orders
sudo /opt/intrusion-sentinel/IntrusionSentinel.Server azure regions list
sudo systemctl restart intrusion-sentinel-azure                                                          # the watch reads them at its next start
```

- With **one region** every attempt has a line to it. With **more than one**, each region needs the names of its
  components, as the log writes them: the application's role name (`AppRoleName`, often the name of the web or function
  app) and the name of the database server. An attempt on a component in no region has no line: none is guessed.
- A component is in one region only. The same application in two regions under one name cannot be told apart in the log.
- The guided setup proposes them: it reads where your resources are with **your** sign-in and sends their names and
  regions to the machine, which compares them with the names in this watch's log. Only what you say yes to is written in
  its settings. The machine needs no new role.
- `azure check` and `xrc-check` name the components that are in no region (`NO LINE`): at most ten, then how many more.
- Cities of one name in several states are one mark each. The number beside them is counted together for all of them,
  also for one that is older than the period shown.
- In one state, a city of at least 50,000 people hides a place of its name that is 20 times smaller: an attempt from that
  small place is shown in the city. When the people of the other place are not known, neither is chosen, unless the city
  is a seat of a higher rank: the attempt is shown in the middle of the country.
- A line says what the log says, not proof: who can write to the application's telemetry can write a false name there. It
  stays as long as its mark does, also for a component that was tried before the period shown.
- **Everyone who sees the map sees the regions.** The names of the components are never shown on it. To show no region:
  `azure regions remove <region>`.

## Signing in to the page with Microsoft Entra ID

The monitoring page shows nothing before signing in. By default people sign in with a user name and a password kept on
the machine (`sudo xrc-page add <name> --viewer` or `--admin`). On a virtual machine in Azure they can sign in with
their own account of the organisation instead, with whatever the organisation asks (a second factor, a managed
device). One way for each machine: with the Entra sign-in on, a user name and a password are not accepted.

**Who sees what.** Whoever holds the Azure role *Virtual Machine Administrator Login* on the machine is an
administrator of the page: the same role that lets a person sign in to the machine as administrator, given in the same
place. It counts when given to the person, to a group the person is in, or on the resource group or the subscription.
*Virtual Machine User Login*, *Owner* and *Contributor* are not enough. Every other account of the organisation is a
viewer and sees the map. The page keeps no list of its own.

**Who does what.** Three people may be needed, or one with all the permissions:

| Who | What to ask | What they give back |
|---|---|---|
| An administrator of Entra ID | Register the application (step 1); if only some people may see the map, require the assignment | The directory (tenant) ID and the application (client) ID |
| Who may assign roles on the virtual machine (*Owner* or *User Access Administrator*) | *Reader* on the machine for its managed identity (step 2); *Virtual Machine Administrator Login* for each administrator of the page | A confirmation |
| An administrator of the machine | Turn the sign-in on (step 3) | |

**1. An administrator of Entra ID registers an application.** *App registrations > New registration*:

- Supported account types: this organisation only (single tenant).
- Platform: **Web**, with two redirect URIs: `<address>/auth/entra/callback` and `<address>/` (where the sign-out
  comes back). `<address>` is what people type to open the page, for example `https://sentinel.example.com:8471`.
- Under *Implicit grant and hybrid flows*, turn on **ID tokens**.

No client secret and no certificate: none is needed, and none is kept on the machine. Note the *Directory (tenant) ID*
and the *Application (client) ID*.

**2. An administrator of Azure lets the machine read the roles.** Give the machine's managed identity the role
**Reader** on the virtual machine (it needs `Microsoft.Authorization/roleAssignments/read`). The machine only reads
who holds the role; it changes nothing in Azure or in Entra ID.

**3. On the machine, turn it on.**

```bash
sudo xrc-page entra
```

It asks the two ids and the address, reads the machine's own Azure id from its metadata, uses the identity the watch
of Azure already uses if there is one, and checks all of it before it changes anything: that Microsoft's sign-in knows
the organisation, and that the identity can read the roles. Then it writes `/etc/intrusion-sentinel/page.env`,
restarts the service and prints what to register. With values that are wrong, nothing changes and it says what is
missing. Without asking: `sudo xrc-page entra --tenant <id> --client <id> --url https://name[:port]`.
`sudo xrc-page status` says how people sign in now.

**What to know.**

- The page must have a name and a certificate that browsers accept, over HTTPS, and the people who enter must be able
  to reach it. Opening the machine's firewall to them is your decision.
- The role is read at the sign-in and again at most 30 minutes later (`Page:Entra:RoleCheckMinutes`, 1 to 60): a role
  taken away stops counting within that time, with nothing to do on the machine. When Azure does not answer, the person
  is a viewer: a missing answer is never a yes.
- A session lasts at most 8 hours and is not renewed. The sign-out also ends Microsoft's session in that browser.
- To let fewer people see the map: in Entra ID, *Enterprise applications >* the application *> Properties >
  Assignment required*, then assign the people.
- For this the machine talks to Microsoft's sign-in (`login.microsoftonline.com`, for its published keys) and to Azure
  Resource Manager (`management.azure.com`, for the role). Nothing else.

**When Microsoft's sign-in is broken and nobody can enter**, on the machine:

```bash
sudo xrc-page entra off
```

The page goes back to the user name and the password, with the accounts it had. The alerts and the watch do not depend
on the sign-in: they go on meanwhile.

**An empty layer is said, not assumed.** When a watch does not answer, the page says that its places are not shown.
When a watch cannot read a source, the page names the source. When the page itself can no longer read the places, it
takes the marks away and says so: yesterday's places are never shown as today's.

How it works: at each round a watch writes `places.json` next to its state, with the places and nothing else. The
service of the page reads the files of the watches of its own machine (`GET /api/azure-places`); it holds no key of a
watch. The package's nginx serves that route as it serves the rest of the map. `sudo xrc-check` says whether the page
reads each watch.

Not shown: what the application calls (a host that is not approved): it is not where an attempt came from.

## Azure-only mode: nothing leaves Microsoft's services

**When to use it.** When the toolkit runs on a virtual machine in Azure and your organisation, or its customer, must
be able to say that nothing the toolkit sends goes to a service outside Microsoft's. Without the mode the toolkit asks
a few public services: who owns an address, its reputation, where the server is, and Telegram for the alerts. With it,
none of them is called, even when a key of theirs is set. It is off unless a person turns it on, and one command
turns it off again.

**The steps**, on the machine:

1. **Put the alerts on Teams**: `sudo xrc-alerts teams`, as in [step 7](#7-start-it-with-the-alerts-on-your-phone).
   Telegram is not used in the mode: without Teams nobody is warned.
2. **Turn the mode on**: `sudo xrc-perimeter on`. It takes the workspace and the identity from the watch of Azure on
   the machine, writes `/etc/intrusion-sentinel/perimeter.env`, restarts every service of the toolkit and prints what
   is now refused. To name another workspace or identity: `--workspace <workspace id>`, `--identity <client id>`.
3. **Give the machine's identity the permission to read Microsoft's threat intelligence** (below). Without it the mode
   still holds; the dossier of an address then says that the owner and the reputation are not available.
4. **Check**: `sudo xrc-check` says that the mode is on, and says so if the alerts are off or no workspace is named.
   `sudo xrc-perimeter status` repeats what is refused.

To go back: `sudo xrc-perimeter off`.

**What changes.**

| | Without the mode | With the mode |
|---|---|---|
| Alerts | Telegram, Teams, or both | Teams only |
| Where an address is | A file of places kept on the machine (DB-IP) | Your own Log Analytics workspace (`geo_info_from_ip_address`) |
| Where the server is on the map | A service that sees its public address | The city of the machine's Azure region |
| Who owns an address, where abuse goes | The public registry (RDAP) | Microsoft's threat intelligence |
| The reputation of an address | CrowdSec CTI, AbuseIPDB, GreyNoise, with their keys | Microsoft's threat intelligence |
| A report to AbuseIPDB | When a person approves it | Refused |

The whole table of what leaves the machine, destination by destination, is in
[the reference](../reference.md#7-the-azure-only-mode-optional).

**What you lose with the mode on.**

- **Telegram.** The alerts go to Teams or nowhere.
- **The abuse contacts of the registry, when Microsoft has no record.** The public registry almost always names an
  abuse desk for an address. Microsoft's record may name none, or there may be no record: the draft of the abuse report
  then has no recipient, and a person finds it by hand.
- **The three reputation services.** One source, Microsoft's, in their place. It says `malicious`, `suspicious`,
  `neutral` or `unknown`; "neutral" is shown as unknown, never as "known to be good".
- **The download of the file of places.** `sudo xrc-geo update` is refused. The places come from the workspace, which
  Microsoft says uses the same kind of free data: not more precise, only asked elsewhere. An address seen for the first
  time has no place for up to 30 seconds. The owner of a network is shown only if a person copies DB-IP's *ASN* file
  to `/opt/intrusion-sentinel/geo/` by hand.
- **The server's exact place.** The marker is at the city of the Azure region, from a table in the toolkit. A region
  that is not in the table has no marker.

- **The name of an address (reverse DNS).** It is not looked up in the mode: the question would reach name servers
  that the owner of the address runs. To have it back, knowing that, set `Investigation__ReverseDnsInAzureOnly=true`
  in `/etc/intrusion-sentinel/site.env`.

**What the mode promises, in exact words.** The toolkit's server calls no service outside Microsoft's. It does not
promise that no packet leaves the machine: the guardians installed beside the server (the egress filter's lists,
CrowdSec, Suricata's rules) have their own updates, which the mode does not touch. CrowdSec is on every machine and
Suricata on every machine with 6 GB of memory or more, because the install puts them there: `sudo xrc-perimeter status`
names the ones on yours, and a machine that must have none is installed with `--without crowdsec,suricata`. The
[reference](../reference.md#7-the-azure-only-mode-optional) has the whole table.

**The permission for Microsoft's threat intelligence.** It is an application permission of Microsoft Graph,
`ThreatIntelligence.Read.All`. The server never gives it to itself: an administrator of Entra ID gives it to the
machine's identity, once. Microsoft says that these APIs need a Microsoft Defender XDR or Microsoft Sentinel licence,
and that they are not available in the US Government and China clouds.

A managed identity has no page in the portal where a permission can be ticked: it is given with an app role
assignment. From a computer where you are signed in with `az` as that administrator:

```bash
# 1. The identity's principal id (its object id, not its client id)
az identity show --resource-group CHANGE-group --name CHANGE-identity --query principalId --output tsv

# 2. Microsoft Graph in your directory: its object id, and the id of the permission
az ad sp show --id 00000003-0000-0000-c000-000000000000 --query id --output tsv
az ad sp show --id 00000003-0000-0000-c000-000000000000 \
  --query "appRoles[?value=='ThreatIntelligence.Read.All'].id" --output tsv

# 3. Give it
az rest --method POST \
  --uri "https://graph.microsoft.com/v1.0/servicePrincipals/CHANGE-identity-principal-id/appRoleAssignments" \
  --body '{"principalId":"CHANGE-identity-principal-id","resourceId":"CHANGE-graph-object-id","appRoleId":"CHANGE-permission-id"}'
```

With the machine's own (system-assigned) identity, its principal id is in the machine's **Identity** page in the
portal. The permission takes some minutes to count. Until then the dossier says
`reputation: Microsoft Graph refused (give the machine's identity the permission ThreatIntelligence.Read.All…)`; it
asks again at the next dossier, with no restart.

> **Not tried on a real directory.** These commands, and the reading of Microsoft Graph's answers, were written from
> Microsoft's documentation and its examples. The documentation lists the reputation and the registration among the
> methods of an IP address, but no real answer for an address was ever seen: if Microsoft answers "not found", the
> dossier says that Microsoft has no record. The places from the workspace were not tried against a real workspace
> either. Tell us what you see.

## When an alert arrives

Do not open or test the host in the message: it may be the attacker's. What to do, in order:
[When it happens](ai-attacks.md#when-it-happens).

## How it is tested

No test needs an Azure account, and none contacts Azure.

| Step | What it proves | Where it runs |
|---|---|---|
| Microsoft's query parser | Every query, and every example in [Attacks on a cloud AI platform](ai-attacks.md), is valid for the tables as Microsoft documents them | With all the other tests, on any computer |
| Microsoft's query engine (the [Kusto emulator](https://learn.microsoft.com/azure/data-explorer/kusto-emulator-overview)) | On invented logs, each query finds the attack and leaves normal traffic alone; a log that arrives two days late is still read; a source that stopped is seen as stopped | On GitHub, at every change to the queries |
| [`azure check`](#5-check-the-connection) on a real workspace | The permission, the sign-in, the real columns and delays | By a person. Done once, in December 2026, for `app-insights` with the sign-in of Azure CLI. **Not yet** for the other sources, nor with a machine's identity |

Each step found what the one before could not. The parser found a reserved word used as a column name, and a sort that the
language does not allow. The real workspace found that the sign-in asked for a permission under a name that not every
Microsoft Entra tenant knows. All three are fixed.

**Why not LocalStack?** [LocalStack for Azure](https://docs.localstack.cloud/azure/developer-tools/kusto-query-language/)
also answers queries, but in December 2026 it does not support `ingestion_time()`. Our queries need it, so as not to miss a
log that arrives late.

To run the engine yourself you need Docker on an Intel or AMD computer: it does not run on ARM, such as Apple silicon. By
starting it you accept [Microsoft's licence](https://aka.ms/adx.emulator.license):

```bash
docker run --rm -d --name kusto -e ACCEPT_EULA=Y -m 4G -p 127.0.0.1:8080:8080 \
  mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest
# wait about half a minute, then:
KUSTO_EMULATOR=http://127.0.0.1:8080 dotnet test tests/IntrusionSentinel.Core.Tests --filter Category=KqlEngine
docker stop kusto
```

The tests delete and create their tables: never point `KUSTO_EMULATOR` at a database you use.

To test the watch against the real application, with real requests and the real workspace, the lab can run trials
of an application of yours with a permit from the watching server: see
[Test an application on Azure](../lab.md#test-an-application-on-azure). A trial says, for each rule a
web request can cause, whether the request was stopped and whether the watch reported it.

## Sources

[Log Analytics access](https://learn.microsoft.com/azure/azure-monitor/logs/manage-access) ·
[Defender continuous export](https://learn.microsoft.com/azure/defender-for-cloud/continuous-export) ·
[Application Gateway logs](https://learn.microsoft.com/azure/application-gateway/application-gateway-diagnostics) ·
[Sampling in Azure Functions](https://learn.microsoft.com/azure/azure-functions/configure-monitoring#configure-sampling)
