# Contract: the private way in the template

`deploy/azure/sentinel-vm.bicep`. All the addresses are examples.

## Parameters

| Parameter | Default | Meaning |
|---|---|---|
| `privateLink` | `false` | `true`: create the machine's side of Azure Private Link for port 443 |
| `privateLinkPrefix` | `10.90.1.0/27` | The range, added to the machine's network, of the load balancer's front end and of the addresses the calls arrive from. Used only with `privateLink`. It must not overlap `addressPrefix` or a network you connect. Give the same value to the install as `MCP_ALLOW` |

## With `privateLink` false

The compiled template has the same resources, properties and outputs with values as before this feature, plus three
outputs that are empty strings.

## With `privateLink` true

| Resource | What |
|---|---|
| The network | a second address range, `privateLinkPrefix`, and a second subnet `private-link` on it, with the same firewall, no lent address for going out, and `privateLinkServiceNetworkPolicies: 'Disabled'` |
| The network card | the same card, now also in the load balancer's back-end pool |
| `<vmName>-lb` | load balancer, Standard, internal: one front end in `private-link`; one back-end pool; one TCP probe on 443; one rule TCP 443 to 443, TCP reset on, idle time 4 minutes |
| `<vmName>-pls` | Private Link service on that front end: one NAT address in `private-link`, `visibility.subscriptions` empty, `autoApproval.subscriptions` empty, `enableProxyProtocol` false |

Never created by this feature: a public address, a rule in the firewall, a role assignment, a private endpoint, a DNS
record.

## Outputs

| Output | With the switch on | Off |
|---|---|---|
| `privateLinkServiceId` | the service's resource id, for a private endpoint | empty |
| `privateLinkAlias` | the service's alias | empty |
| `privateLinkRange` | `privateLinkPrefix`: the value for `MCP_ALLOW` | empty |

## What a person does, never the template or an agent

- Runs `az deployment group what-if`, then the deployment.
- Approves or refuses each connection that asks (portal, **Private Link service → Private endpoint connections**).
- Gives the application's owner the id or the alias, and, if they must find the service themselves, a role on it.
- Removes the load balancer and the service by hand after turning the switch off: an incremental deployment does not
  delete what the template no longer names.
