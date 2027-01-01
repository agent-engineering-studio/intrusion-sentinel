# Connect an application or an agent platform

An application of yours on Azure (an agent platform, a function, a workflow) can ask Intrusion Sentinel what it sees.
It calls the machine on port 443, over HTTPS, with a key. This page says what must be in place, in which order, and
what to ask of whom.

> **Experimental.** Opening port 443 to an application's outgoing addresses was tried on a real subscription. The
> private way was not, and neither was the automatic renewal of the certificate.

Every name and address below is an **example**: `203.0.113.10` is the machine, `198.51.100.…` are the application's
outgoing addresses, `svc-01.example.com` is the machine's name. Replace them, and every `CHANGE`, with yours.

## Four doors, in this order

A call passes four checks. The error says which one stopped it:

| What the application gets | What stopped it | Where to look |
|---|---|---|
| Nothing, then a timeout | The network | The firewall in Azure (network security group), the machine's own firewall, a block of that address |
| An SSL or certificate error | The certificate | The machine's certificate is self-signed, expired, or for another name |
| `403 Forbidden` | The list in nginx | The address is not in `MCP_ALLOW`, or the path is not one the site publishes |
| `401` | The key | Missing or wrong. The network and the certificate are right |

Fix them one at a time, from the top: a door further down cannot be tested while one above it is closed.

**Which address to call.** An MCP client calls `https://svc-01.example.com/intrusion-mcp/mcp`. A program that uses the
REST API calls the paths under `https://svc-01.example.com/intrusion-mcp/api/`.

## 1. Open the network

**Find the application's outgoing addresses.** For an Azure Function App:

```bash
az functionapp show --resource-group CHANGE-group --name CHANGE-app --query outboundIpAddresses --output tsv
```

Azure may move the application to another address of a longer list, `possibleOutboundIpAddresses`. If the calls stop one
day with a timeout, look there first.

**Find the machine.** `az` looks only in the active subscription, and the machine should be in another one than the
application. This looks in all those you can see:

```bash
az account list --query "[].id" --output tsv | while read -r sub; do
  az network public-ip list --subscription "$sub" \
    --query "[?ipAddress=='203.0.113.10'].{name:name, group:resourceGroup}" --output table </dev/null
done
```

Nothing found: the machine is in another tenant (`az login --tenant CHANGE`), or your account may not read its resource
group.

**Let the addresses in, in Azure.** If you created the machine with [the template](machine.md), add them to
`allowedHttpsSources`, next to those already there, and run steps 2 and 3 of that page again. Otherwise add a rule:

```bash
az network nsg rule create --subscription CHANGE-subscription --resource-group CHANGE-group --nsg-name CHANGE-nsg \
  --name AllowHttpsFromMyPlatform --priority 110 --direction Inbound --access Allow --protocol Tcp \
  --source-address-prefixes 198.51.100.11 198.51.100.12 --source-port-ranges '*' \
  --destination-address-prefixes '*' --destination-port-ranges 443
```

The priority must be free, and a lower number than any rule that refuses port 443. The template writes the firewall
whole: a rule added by hand is lost the next time you run it.

**Let them in on the machine too.** `MCP_ALLOW` replaces the whole list, so give the addresses already there as well;
`sudo xrc-check` shows them. In the folder of the package:

```bash
sudo MCP_ALLOW="203.0.113.77 198.51.100.11 198.51.100.12" ./install.sh
```

Here `203.0.113.77` is an address that was already let in. The page's own list is kept in
`/etc/intrusion-sentinel/page-network.env`: it need not be given again.

## 2. Give the machine a name and a certificate

Without a certificate of yours the site has a self-signed one. You can choose to trust it on your laptop; many platforms
refuse it and have no setting to accept it. You need a name in a domain of yours, and a certificate for that name from
an authority the platform trusts.

**Why a public DNS, if the network is private?** They are two questions. The network says *where a call passes*; the
certificate says *who answers*. A private network does not make a self-signed certificate trusted. A public authority
gives a certificate only to whoever proves that the domain is theirs, and the proof can be a `TXT` record in the public
DNS. The machine does not have to be reachable from the internet, and its address can stay in a private DNS.

**What becomes public.**

| | Public? |
|---|---|
| The name | Yes, for good: public certificates are listed in registers anybody can read (Certificate Transparency) |
| The machine's address | Only if you write it in the public DNS |
| Access to port 443 | No: only the addresses you listed, and every call needs its key |
| The private key and the data | No |

Choose a **neutral name**, `svc-01` rather than `security` or `sentinel`. It protects nothing by itself, but it does not
point at the machine either. Decide before you ask for the certificate: the registers do not forget.

**Ask for the certificate**, on the machine. This example uses Let's Encrypt and the check through the DNS, which opens
no port:

```bash
sudo apt-get install -y certbot
sudo certbot certonly --manual --preferred-challenges dns -d svc-01.example.com
```

It shows a `TXT` record for `_acme-challenge.svc-01.example.com`. Create it, and **before you press Enter** check from
another terminal that it is there: `dig +short TXT _acme-challenge.svc-01.example.com`.

**Give it to the site**, with the same list of addresses as above:

```bash
sudo MCP_ALLOW="203.0.113.77 198.51.100.11 198.51.100.12" \
     MCP_CERT=/etc/letsencrypt/live/svc-01.example.com/fullchain.pem \
     MCP_CERT_KEY=/etc/letsencrypt/live/svc-01.example.com/privkey.pem ./install.sh
```

Give the two files again every time you give `MCP_ALLOW`, or the self-signed certificate comes back.

**Check it** from a computer whose address is let in, without `-k`:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' https://svc-01.example.com/intrusion-mcp/api/
```

Any HTTP code without an SSL error means that the certificate is good. From now on everybody uses the name: a program
that still calls the machine by its address gets a certificate error.

**The renewal.** These certificates last 90 days at most, and one asked with `--manual` does not renew itself. For
everyday use, [delegate the one record of the check](architecture.md#the-page-from-outside-the-office) to a small DNS
zone of its own, give the machine the right to write in that zone only, and reload nginx after each renewal
(`sudo systemctl reload nginx`). The toolkit does not set this up.

**Two shortcuts to avoid.** The certificate of another site of yours is for that site's name, not for this one. And a
certificate for the whole domain (`*.example.com`) would work, but whoever took its key from this machine could pass for
any of your sites.

## 3. Give the application its own key

Never the main key. On the machine, in the folder of the package, store one that only reads:

```bash
sudo ./install.sh --read-key my-platform
```

The application sends it in the header `X-API-Key`. Keep it where the application keeps its secrets, and never in a
message or a ticket. `sudo ./install.sh --remove-key my-platform` takes it away.

## Production and staging

One name and one certificate serve both. Before you connect the second one:

- **Compare the outgoing addresses.** Applications in the same region can go out from the very same shared addresses.
  Then the rule made for production **already lets staging in**, and the network cannot tell them apart. If they
  differ, add the new ones next to the old ones, in Azure and in `MCP_ALLOW`.
- **Give each its own key**, for example `my-platform-prod` and `my-platform-staging`. The key is what tells them apart,
  and one can be removed without the other.
- **Decide whether staging should be there.** It would read the real attacks and addresses of this machine, often with
  more people and weaker controls than production. If not, do not give it a key.

## Then, a private way

The outgoing addresses of many Azure services can change and are shared with other customers, so the key is the only
real lock. Opening port 443 to them is good for a start. There are two better ways, and both need **virtual network
integration** on the application, which not every plan has:

| Way | What it gives |
|---|---|
| [A private way in](architecture.md#a-private-way-in-for-an-application), with Azure Private Link | Nothing open to the internet. Prefer this one |
| A NAT gateway on the application's network | One outgoing address, yours alone and fixed. Port 443 stays public, open to that address only |

- Being **in the same tenant is not enough** for the private way: it does not join two networks.
- **Keep the same name.** A private DNS zone called exactly `svc-01.example.com`, linked to the application's network,
  gives the private endpoint's address there. The certificate stays good and the application's settings do not change.
- **Then close the public way**: take the application's addresses out of the firewall and of `MCP_ALLOW`. If you also
  take the public address out of the DNS, people outside need another way to the private network, such as a VPN.

## What to ask of whoever manages Azure and the DNS

A text to adapt and send. It holds no key and no password.

> To connect our platform to the security machine we need two things.
>
> **Now: a name and a certificate**
> - A name, for example `svc-01.example.com`, with an `A` record to the machine's address. Port 443 stays open only to
>   the addresses we list.
> - The delegation (`NS` records) of `_acme-challenge.svc-01.example.com` to a small DNS zone of its own, where the
>   machine may write. The certificate can then renew itself, with no right on the rest of the domain.
> - Or a certificate for that name from your own public authority: we send the request (CSR), the private key stays on
>   the machine. Who takes care of the renewal?
>
> **Later: a private way**
> - Can we turn on virtual network integration for the application?
> - May we use Private Link, which shows port 443 only, with one private endpoint for each environment?
> - A private DNS zone for that name, linked to each environment's network.
>
> Please tell us the name, who manages the domain's DNS, and whether staging may read this machine's real security data.

## Sources

[Outgoing addresses of an app](https://learn.microsoft.com/azure/app-service/overview-inbound-outbound-ips) ·
[Virtual network integration of an app](https://learn.microsoft.com/azure/app-service/overview-vnet-integration) ·
[Network security groups](https://learn.microsoft.com/azure/virtual-network/network-security-groups-overview) ·
[The checks of Let's Encrypt](https://letsencrypt.org/docs/challenge-types/)
