# Protecting the machine on Azure

The machine that watches an application on Azure is itself a target: whoever takes it can stop the watch or read what
it sees. This page shows every way in and out of that machine, what closes each one, and how to let an application in
your own Azure reach Intrusion Sentinel's MCP server without opening a port to the internet.

> **Experimental.** The first part describes what [the template](machine.md) creates and what the install does: that is
> the system as it is. The section [A private way in for an application](#a-private-way-in-for-an-application) is
> written from Microsoft's documentation. The template now creates the machine's side of it (`privateLink`) and the
> install publishes the MCP server (`MCP_ALLOW`), but **nobody has tried the private way on a real subscription yet**:
> look at what the deployment would do before you run it, and try a connection before you rely on it.

All the values below are **examples**.

## The whole picture

```mermaid
flowchart LR
  subgraph PEOPLE[People]
    ADMIN[Administrator]
    VIEWER[Whoever looks at the page]
  end

  subgraph APPNET[Your application's network]
    APP[Application or agent platform<br/>virtual network integration]
    PE[Private endpoint]
  end

  subgraph SENTINELNET[The machine's own network, in another subscription]
    BASTION[Azure Bastion]
    PLS[Private Link service]
    LB[Internal load balancer<br/>Standard]
    subgraph VM[The machine]
      NGINX[nginx<br/>443: /intrusion-mcp/<br/>8471: the page]
      SERVER[Intrusion Sentinel<br/>127.0.0.1 only]
    end
  end

  subgraph MICROSOFT[Microsoft's services]
    ENTRA[Microsoft Entra ID]
    LOGS[Log Analytics workspace]
    TEAMS[Teams workflow]
  end

  ADMIN -- portal, Entra ID account --> BASTION -- SSH inside the network --> VM
  VIEWER -. a private way you choose .-> NGINX
  VIEWER -- signs in --> ENTRA
  APP --> PE -- Microsoft's network --> PLS --> LB -- 443 --> NGINX
  NGINX -- key checked --> SERVER
  SERVER -- managed identity, read only --> LOGS
  SERVER -- alerts --> TEAMS
  SERVER -- who holds the role --> ENTRA
```

The firewall of the machine's network lets **nothing** in from the internet. Going out, it lets only the web (ports 80
and 443) and the clock.

## Every door, and what closes it

| Door | Who uses it | The way | The network lock | The identity lock |
|---|---|---|---|---|
| A terminal | An administrator | Azure Bastion, from the Azure portal | No SSH rule from the internet: SSH arrives only from inside the machine's network | Their own Microsoft Entra ID account and the role *Virtual Machine Administrator Login*, or the administrator's SSH key |
| The monitoring page (port 8471) | People | A private way that you choose: see [the page, from outside the office](#the-page-from-outside-the-office) | No rule for this port in the template | Nothing is shown before signing in: a password kept on the machine, or [Microsoft Entra ID](connect.md#signing-in-to-the-page-with-microsoft-entra-id) |
| The MCP server and the API (port 443, `/intrusion-mcp/`): one server for the machine and for every watch of Azure on it | An AI agent, an agent platform | A private endpoint, or the addresses in `allowedHttpsSources` | nginx lets in only the addresses you list; the server itself listens on `127.0.0.1` | A key in the header `X-API-Key`, with a role: give a platform a key that only reads. A key that reads the machine reads every watch: no watch is published by itself |
| Going out to the logs | The machine | HTTPS to Microsoft's APIs | Only ports 80, 443 and the clock leave the network | The machine's managed identity, with *Log Analytics Data Reader* on the workspace and nothing more |
| Going out to Teams | The machine | HTTPS to the address of a Teams workflow | The same rule | The address is a secret kept on the machine |

Three rules hold for every door:

- **Two locks, never one.** A network rule says where a call may come from; an identity says who it is. An address
  shared with other customers of Azure is not an identity.
- **Read only.** The machine's identity reads logs and reads who holds a role. It can change nothing in Azure or in
  Microsoft Entra ID.
- **Another subscription.** The machine lives outside the subscription it watches: whoever takes control of the
  application must not be able to stop the watch, change its firewall or read its disk.

## A private way in for an application

When an application of yours on Azure (an agent platform, a function, a workflow) must call the MCP server, a public
rule in the firewall is the weak choice: the outgoing addresses of most Azure services are shared with other customers.
Azure Private Link gives a private way instead. Nothing is opened to the internet, and the two networks do not have to
be joined.

```mermaid
sequenceDiagram
  participant A as Application<br/>(virtual network integration)
  participant E as Private endpoint<br/>in the application's network
  participant S as Private Link service<br/>in the machine's network
  participant L as Internal load balancer
  participant N as nginx on the machine
  participant I as Intrusion Sentinel
  A->>E: HTTPS to the machine's name (a private address)
  E->>S: Microsoft's network, never the internet
  S->>L: the caller's address becomes a private one of the machine's network
  L->>N: port 443
  N->>I: only /intrusion-mcp/, only from that private range
  I-->>A: the answer, if the key is valid
```

**On the machine's side** (whoever owns the machine's resource group), [the template](machine.md#a-private-way-in)
creates all four when you give it `privateLink=true`:

1. An **internal load balancer** of the *Standard* tier, with the machine's network card in its back-end pool and one
   rule for port 443. Private Link does not work with the *Basic* tier, nor with a pool made of IP addresses.
2. A **Private Link service** tied to the load balancer's front-end address, in the same region. Leave its visibility
   to *role-based access control only*, and approve by hand each connection that asks: a request you do not know is
   refused.
3. The subnet that gives the service its private addresses needs the setting *private link service network policies*
   turned off.
4. The machine keeps its own public address for going out. A machine behind an internal Standard load balancer has no
   other way out to the internet.

The load balancer and the service live in a small address range of their own (`privateLinkPrefix`, `10.90.1.0/27`
unless you change it). The load balancer checks that the machine is alive by opening a connection on port 443 and
closing it: that check needs no key and receives nothing of the server.

Then, on the machine, publish the MCP server for that range and nothing else:

```bash
sudo MCP_ALLOW="10.90.1.0/27" ./install.sh
```

Without a site on port 443 the load balancer finds nothing alive and no call passes: publish first.

**On the application's side** (whoever owns the application):

1. **Virtual network integration** on the application, so that its calls leave through a network of yours. It needs a
   dedicated plan; the cheapest plans do not have it.
2. A **private endpoint** that points to the Private Link service, in a subnet other than the integration's.
3. A **private DNS record** that gives the machine's name the private endpoint's address, so that the name in the
   certificate is the name the application calls.

**What changes on the machine.**

- nginx no longer sees the caller's address: every call arrives from a private address of the service's range. Let in
  that range, and nothing else: it is what `MCP_ALLOW` is for. The address in the page's and the log's records is then
  that private one too.
- The **key** is what says who is calling. Give the application a key of its own, with the role that only reads
  (`query`), never the machine's main key: it can be revoked alone, and it cannot propose a fix or ask for an action.
  On the machine, `sudo ./install.sh --read-key my-platform` stores one (it asks for the key and keeps only its
  SHA-256), and `sudo ./install.sh --remove-key my-platform` removes it; the other keys stay as they are.
- Each key is counted alone for the limit of 120 calls a minute, so a shared address does not mix two callers that
  have two keys.
- Private Link drops a connection that stays silent for about five minutes. The MCP server keeps nothing open between
  two calls (each call is one request and its answer), and the site the install writes closes a connection idle for
  60 seconds (nginx's own default is 75), well before that: in a site of your own, do not raise `keepalive_timeout`
  above four minutes. A single call that stays silent for more than 60 seconds is cut by nginx (`proxy_read_timeout`),
  not by Private Link.
- A [test from the lab](../lab.md#test-an-application-on-azure) cannot be judged through this way: the server sees
  the private address, not the lab's public one, and every trial ends `not judged` (`address-unknown`). Run the lab
  through a way where nginx sees the lab's own public address.
- Only IPv4 and TCP pass.

**What it does not do.** A private endpoint serves an application inside Azure. It does not help a person at home: a
laptop is not in that network. For people, see the next section.

## The page, from outside the office

The page is for people, and people work from many places. The template opens no port for it. These are the ways, from
the most closed:

| Way | What it needs | What it costs you |
|---|---|---|
| A VPN gateway on the machine's network, signing in with the Microsoft Entra ID account | A gateway, and a client on each laptop | The gateway is billed by the hour |
| The private network your organisation already has (a VPN, a peered network) | A connection between that network and the machine's | Nothing new, if the network exists |
| A rule in the firewall for the page's port, only from fixed public addresses | Addresses that do not change | From home it does not open |
| A rule for the page's port from everywhere, with the Microsoft Entra ID sign-in on | A name and a certificate browsers accept; *Assignment required* on the application in Entra ID | The sign-in page is seen and scanned by the whole internet |

With the last way, turn the Microsoft Entra ID sign-in on **before** you open the port: a password kept on the machine
should never be what stands between the page and the internet. In Entra ID, *Assignment required* keeps out the guests
and every account you did not name.

**The certificate.** A certificate checked over the web cannot be issued for a machine closed to the internet: use one
checked through the DNS, or one from your organisation. Do not give the machine the right to write in your whole DNS
zone to renew it. Delegate the one record of the check (`_acme-challenge.<name>`) to a small zone of its own, and give
the right on that zone only.

## What the template creates, and what you add

| Piece | In the template today | By hand |
|---|---|---|
| The network, the firewall, the public address for going out, the machine, the alert when it stops | Yes | |
| HTTPS from the addresses in `allowedHttpsSources` | Yes, empty by default | |
| Sign-in to the machine with Microsoft Entra ID (`entraLogin`) | Yes | The roles, given by a person |
| The roles of the machine's identity | | Always a person: [step 3](connect.md#3-give-it-permission-to-read) |
| Azure Bastion | | In the portal: [which Bastion](machine.md#which-bastion) |
| The internal load balancer and the Private Link service | Yes, with `privateLink=true`; off by default | The approval of each connection, always a person |
| The site that publishes `/intrusion-mcp/` and the watches of Azure on port 443 | By the install, with `MCP_ALLOW`; not by the template | On a machine that already has a site on port 443: the block the install prints |
| The private endpoint, the integration and the DNS record | | Yes, by the application's owner |
| A way in for the page | | One of the four above |
| The renewal of a certificate checked through the DNS | | Yes |

## What stays open

- **The machine itself.** Whoever can change it can stop the watch: keep it updated and let few people into its
  resource group.
- **The application that holds the key.** If the application is taken, whoever took it reads what Intrusion Sentinel
  sees, and what it does not see. That is why its key only reads, and why it is connected only once the application's
  own doors are closed.
- **The way out.** The machine can reach the whole web on ports 80 and 443. The
  [Azure-only mode](connect.md#azure-only-mode-nothing-leaves-microsofts-services) makes the toolkit's server call
  Microsoft's services only; it does not change the firewall.

## Sources

[Azure Private Link service](https://learn.microsoft.com/azure/private-link/private-link-service-overview) ·
[Private Link: questions and answers](https://learn.microsoft.com/azure/private-link/private-link-faq) ·
[Virtual network integration of an app](https://learn.microsoft.com/azure/app-service/overview-vnet-integration) ·
[Going out from a virtual network](https://learn.microsoft.com/azure/virtual-network/ip-services/default-outbound-access)
