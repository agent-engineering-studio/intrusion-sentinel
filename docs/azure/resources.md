# The Azure resources, drawn

Which resources Intrusion Sentinel needs on Azure, how they are connected and how each one must be set. Five diagrams,
each with a table of settings: use them to prepare the work, to ask the right person for the right thing, or to check
a setup that exists.

> **Experimental.** The diagrams show what [the template](machine.md) creates and what the guides ask you to set.
> Each guide says what was tried on a real subscription and what was not. In particular, nobody has tried
> [the private way in](#5-the-private-way-in-optional) on one yet.

In every diagram a **solid** line is always there and a **dashed** line is optional. The names are **examples**.

## 1. Where each resource goes

Everything is in **one Microsoft Entra tenant**. The machine lives in a subscription **other than the one it watches**:
whoever takes control of the application must not be able to stop the watch.

```mermaid
flowchart LR
  subgraph TENANT["One Microsoft Entra tenant"]
    subgraph WATCHED["Watched subscription"]
      APP["Your application<br/>and its resources"]
    end
    subgraph LOGSUB["Subscription for security, if you can"]
      LAW[("Log Analytics<br/>workspace")]
    end
    subgraph SENTINELSUB["Another subscription"]
      subgraph GROUP["Resource group of the machine only"]
        VM["Virtual machine<br/>sentinel-01"]
      end
    end
  end
  TEAMS["Microsoft Teams<br/>channel"]
  CLAUDE["Claude or another<br/>AI agent"]

  APP -->|sends its logs| LAW
  VM -->|reads, every minute| LAW
  VM -->|alerts| TEAMS
  CLAUDE -.->|HTTPS 443, with a key| VM
```

| Resource | How to set it | Why |
|---|---|---|
| Resource group of the machine | Of its own, in a subscription other than the watched one | Few people in it: whoever can change the machine can stop the watch |
| Log Analytics workspace | Where the people and programs of the application cannot write, if you can | Whoever can change it can hide an attack |
| Several workspaces, such as production and staging | One machine, one watch for each: [more than one workspace](connect.md#more-than-one-workspace) | Each has its own approved hosts |

To watch the application, the machine never connects to it: it reads only the logs.

## 2. The logs: what sends what

Four sources, one workspace. Turn on only the ones you have.

```mermaid
flowchart LR
  subgraph WATCHED["Watched subscription"]
    AI["Application Insights"]
    DEF["Defender for Cloud"]
    SQL["Azure SQL server"]
    WAF["Application Gateway<br/>with web firewall (WAF)"]
  end
  LAW[("Log Analytics<br/>workspace")]
  VM["The machine"]

  AI -.->|linked to the workspace| LAW
  DEF -.->|continuous export| LAW
  SQL -.->|auditing| LAW
  WAF -.->|diagnostic setting| LAW
  VM -->|managed identity, read only| LAW
```

| Resource | What to set in the portal | Name of the source |
|---|---|---|
| Application Insights | *Properties*: linked to this workspace. Check [the sampling](connect.md#1-send-the-logs-to-one-workspace) too: it can leave out the call that matters | `app-insights` |
| Defender for Cloud | *Environment settings* → the subscription → *Continuous export* → *Log Analytics workspace*: security alerts, streaming | `defender` |
| Azure SQL **server** | *Auditing*: on, to *Log Analytics* | `sql-audit` |
| Application Gateway | *Diagnostic settings*: the firewall log, to the workspace, destination *Resource specific* | `waf` |

The web firewall of Front Door and the logs of API Management are **not** read by this version. The steps:
[Connect Azure, step 1](connect.md#1-send-the-logs-to-one-workspace).

## 3. The machine and its network

What the template `sentinel-vm.bicep` creates: five resources, and two more with the alert by e-mail. Azure Bastion is
not in the template: you add it in the portal.

```mermaid
flowchart LR
  CALLER["Addresses in<br/>allowedHttpsSources"]
  ADMIN["Administrator,<br/>from the portal"]
  PIP["Fixed public address<br/>sentinel-01-ip"]
  BASTION["Azure Bastion"]
  MAIL["Alert when it stops<br/>sentinel-01-stopped"]
  OUT["Microsoft's services,<br/>Teams, packages"]

  subgraph VNET["Network sentinel-01-vnet"]
    subgraph SUBNET["Firewall sentinel-01-nsg"]
      VM["Virtual machine<br/>sentinel-01<br/>with its network card<br/>sentinel-01-nic"]
    end
  end

  CALLER -.->|TCP 443| PIP
  PIP -.-> VM
  ADMIN --> BASTION
  BASTION -->|SSH| VM
  MAIL -.->|watches| VM
  VM -->|TCP 80, 443<br/>UDP 123| OUT
```

The machine also goes out through its fixed public address.

What the firewall (network security group) lets through:

| Direction | Port | From or to | Rule in the template |
|---|---|---|---|
| In | TCP 443 | Only the addresses in `allowedHttpsSources`. Empty: nobody | `AllowHttpsFromApprovedSources` |
| In | TCP 22 (SSH) | **Never** the internet: only from inside the network, through Bastion | None, on purpose |
| In | TCP 8471 (the monitoring page) | Closed to the internet. You choose [a way in for people](architecture.md#the-page-from-outside-the-office) | None, on purpose |
| Out | TCP 80, 443 | The internet | `AllowWebOut` |
| Out | UDP 123 | The internet: the clock | `AllowClockOut` |
| Out | Everything else | The internet | `DenyOtherInternetOut`: refused |

On the machine, port 443 answers only after the install publishes it, for the addresses you give in `MCP_ALLOW`. The
address range of the network is the parameter `addressPrefix`. The steps: [A machine on Azure](machine.md).

## 4. Who may do what: identities and roles

The template gives **no role**. A person who may assign roles (*Owner* or *User Access Administrator*) gives them.

```mermaid
flowchart LR
  MI["Managed identity<br/>of the machine"]
  ADMIN["Administrator"]
  USER["Who enters the machine<br/>without sudo"]

  LAW[("Log Analytics<br/>workspace")]
  VM["Virtual machine"]
  GROUP["Resource group<br/>of the machine"]
  GRAPH["Microsoft Graph"]

  MI -->|Log Analytics Data Reader| LAW
  MI -.->|ThreatIntelligence.Read.All| GRAPH
  MI -.->|Reader| VM
  ADMIN -.->|Virtual Machine<br/>Administrator Login| VM
  USER -.->|Virtual Machine<br/>User Login| VM
  ADMIN -.->|Reader| GROUP
  USER -.->|Reader| GROUP
```

| To whom | Role | On what | When |
|---|---|---|---|
| The machine's identity | *Log Analytics Data Reader* | Each workspace, and nothing wider | Always: [step 3](connect.md#3-give-it-permission-to-read) |
| The machine's identity | *Reader* | The virtual machine | Only if people sign in to the page with [Microsoft Entra ID](connect.md#signing-in-to-the-page-with-microsoft-entra-id) |
| The machine's identity | `ThreatIntelligence.Read.All`, a permission of Microsoft Graph | The tenant | Only with the [Azure-only mode](connect.md#azure-only-mode-nothing-leaves-microsofts-services). An administrator of Entra ID gives it |
| An administrator | *Virtual Machine Administrator Login* | The virtual machine | To enter with `entraLogin`, or to be an administrator of the page with Microsoft Entra ID |
| Who enters without `sudo` | *Virtual Machine User Login* | The virtual machine | With `entraLogin` |
| Both | *Reader* | The resource group of the machine | To see the machine in the portal, which Bastion needs |

**Two identities.** With your own identity (`identityId`) and `entraLogin=true`, the machine has two. Give the roles to
yours, and write its client id in `Azure__ManagedIdentityClientId`:
[why](machine.md#the-machines-identity-and-why-there-can-be-two).

## 5. The private way in (optional)

For an application of yours on Azure that must call the MCP server with no port open to the internet. The template
creates the machine's side with `privateLink=true`; the application's owner creates the other. **Not tried yet on a
real subscription.**

```mermaid
flowchart LR
  subgraph APPNET["The application's network"]
    APP["Application"]
    DNS["Private DNS<br/>record"]
    PE["Private<br/>endpoint"]
  end
  subgraph VNET["The machine's network"]
    PLS["Private Link<br/>service<br/>sentinel-01-pls"]
    LB["Internal load<br/>balancer<br/>sentinel-01-lb"]
    VM["Virtual<br/>machine<br/>sentinel-01"]
  end

  APP -->|name| DNS
  APP -->|443| PE
  PE -->|a person<br/>approves| PLS
  PLS --> LB
  LB -->|443| VM
```

From the private endpoint to the service, the calls stay on Microsoft's network.

| Side | Resource | How to set it |
|---|---|---|
| The machine | Private Link service | Found only by who has a role on it. Approve each connection by hand |
| The machine | Internal load balancer | Tier *Standard*, one rule for port 443, the machine's network card in its pool |
| The machine | Subnet `private-link`, for the service and the load balancer | Its range is `privateLinkPrefix`. The setting *private link service network policies* is off: the template does it |
| The machine | The install | `MCP_ALLOW` with the output `privateLinkRange` of the deployment, and for the application a key that only reads |
| The application | Virtual network integration | A plan that has it: the cheapest do not |
| The application | Private endpoint | In a subnet other than the integration's |
| The application | Private DNS record | The machine's name, with the private endpoint's address |

The details and the limits: [A private way in for an application](architecture.md#a-private-way-in-for-an-application).

## The checklist

In this order. When a step belongs to somebody else, ask them before you start.

1. The logs of the application reach **one workspace** ([diagram 2](#2-the-logs-what-sends-what)).
2. A **resource group** for the machine, in another subscription ([diagram 1](#1-where-each-resource-goes)).
3. The **machine**, with the template: look with `what-if`, then create ([diagram 3](#3-the-machine-and-its-network)).
4. The **roles**, given by a person ([diagram 4](#4-who-may-do-what-identities-and-roles)).
5. The **install**, the approved hosts and the alerts on Teams: [Connect Azure](connect.md#4-write-the-settings).
6. Only if an application must call it: the **private way in** ([diagram 5](#5-the-private-way-in-optional)).
7. On the machine, `sudo xrc-check`: it says whether the setup is whole, and what is missing.

`deploy/azure/setup.sh` does most of steps 3, 4 and 5 for you, asking first:
[the guided setup](connect.md#the-setup-sign-in-start-it-answer).
