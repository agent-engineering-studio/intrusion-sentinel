# Research: A private way in for an application

Facts about Azure are from Microsoft's documentation, read on 2026-12-31; none was tried on a subscription.

## What Azure Private Link asks of the machine's side

- **Decision**: an internal Standard load balancer whose back-end pool holds the machine's network card.
- **Rationale**: the Private Link service works only on a Standard load balancer, and only when the pool is made of
  network cards, not of IP addresses ("Private Link service", Limitations 1 and 2).
- **Alternatives**: an application gateway with its own private link (a larger and dearer piece, and a second place
  where TLS ends); a peering of the two networks (joins them, which the organisation chose not to do).

## Who may connect

- **Decision**: `visibility.subscriptions` and `autoApproval.subscriptions` both empty.
- **Rationale**: with an empty visibility list the service is found only by who has a role on it; with an empty
  auto-approval list every connection waits for a person ("Control service access").
- **Alternatives**: a parameter with the application's subscription for the visibility. Left out: a person can add it
  in the portal, and a wrong list in a parameter file would open the service wider than meant.

## The caller's address

- **Decision**: `enableProxyProtocol` stays false; nginx lets in the service's own range.
- **Rationale**: the service replaces the caller's address with one of its NAT addresses, taken from a subnet of the
  machine's network. With the proxy protocol on, the header is also added to the load balancer's health probes, and
  every listener must expect it: a mistake there closes the way in for everyone. The key already says who calls.
- **Alternatives**: proxy protocol v2 with a second nginx listener. A later specification, if the real address is ever
  needed for a decision.

## The health probe

- **Decision**: a TCP probe on port 443.
- **Rationale**: it opens a connection and closes it. It needs no key and no path, sends no request and gets no content;
  nginx's `allow` lines do not apply to it, so its source (Azure's own address `168.63.129.16`) needs no place in
  `MCP_ALLOW`. An HTTPS probe would need a path answered without a key and an `allow` for Azure's address.
- **Alternatives**: an HTTPS probe on a path of its own. More to open for nothing gained: "nginx answers on 443" is all
  the load balancer needs to know.

## Idle connections

- **Decision**: `keepalive_timeout 60s` in the site; the rule's idle time 4 minutes with TCP reset.
- **Rationale**: the Private Link service drops a connection idle for about 5 minutes without telling either end
  (Limitation 5). The MCP server is stateless: a call is one request and one answer, and nothing stays open between
  two calls. nginx then closes the idle connection first, in the open, and the caller opens a new one.

## Going out

- **Decision**: nothing changes; the machine keeps the public address on its card.
- **Rationale**: a machine in the pool of an internal Standard load balancer has no way out by default; a public
  address on its card is an explicit way out and wins over the load balancer ("Use SNAT for outbound connections",
  method 2).

## The range for the private way

- **Decision**: a second address range in the machine's network, `privateLinkPrefix`, with one subnet that has
  `privateLinkServiceNetworkPolicies: 'Disabled'`.
- **Rationale**: today the machine's one subnet takes the whole network, so there is no room for another. A range of
  its own is also what a person gives to `MCP_ALLOW`: it is known before the deployment and holds nothing else.
- **Alternatives**: NAT addresses in the machine's own subnet. Then `MCP_ALLOW` would let in the whole subnet, and the
  setting about network policies would change on the subnet the machine lives in.

## Another site on port 443

- **Decision**: do not publish; say why; print the block.
- **Rationale**: two `server` blocks can share a port, but which one answers a name is decided by the customer's
  configuration, and a `default_server` of theirs would hide ours or ours theirs. The install never guesses in someone
  else's web server.

## What was confirmed while building (T011)

- The template was compiled with the Bicep CLI 0.50.24, downloaded from its official releases and run on this machine
  only (`bicep build`): no error and no warning. The compiler checks every property against the resource types of
  `Microsoft.Network/loadBalancers@2024-05-01` and `Microsoft.Network/privateLinkServices@2024-05-01`. Nothing was sent
  to Azure.
- The compiled template was compared with the one compiled from `main`: two parameters and three outputs added; two
  resources added, each with the condition `privateLink`; two resources changed, the network and the network card, each
  only inside an `if(privateLink, …)`; every other resource identical, the machine included.
- Property names read in Microsoft's template reference: `visibility.subscriptions`, `autoApproval.subscriptions`,
  `enableProxyProtocol`, `loadBalancerFrontendIpConfigurations`, `ipConfigurations` (Private Link service);
  `privateLinkServiceNetworkPolicies` (subnet).
- The site's functions were also run on bash 5.2 with mawk, in an Ubuntu container without a network: the range check
  refuses `0.0.0.0/0`, `::/0` and a /7; another site on port 443 is found, ours is not counted.
- From the safety review of the build: the Private Link service now waits for the network card (`dependsOn`), so that
  two changes of one load balancer do not run together; and Azure approves at once an endpoint created by someone who
  already holds the right to approve on the service, which the guide now says.
- Not confirmed: anything that needs a subscription (the what-if, the deployment, a connection). See Phase 5 of the
  tasks.

## How the request is given

- **Decision**: the variable `MCP_ALLOW`, with `none` to remove.
- **Rationale**: every other setting of the install with a list of addresses is a variable that an `--env-file` can
  carry (`TRUSTED_SOURCES`, `DASHBOARD_ALLOW`), kept by a later run that does not give it.
- **Alternatives**: an option `--publish-mcp <ranges>`. It would be the only list of addresses given as an option.
