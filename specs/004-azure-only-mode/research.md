# Research: Azure-only mode

Read on Microsoft Learn on 2026-12-29. Nothing here was tried against a real service.

## A Teams channel through a workflow

- **Decision**: post an Adaptive Card to the address that the Teams workflow "Send webhook alerts to a channel" gives.
  Body: `{"type":"message","attachments":[{"contentType":"application/vnd.microsoft.card.adaptive","content":{…}}]}`.
- **Rationale**: Office 365 connectors and their incoming webhooks were retired in May 2026. Microsoft names the Workflows
  app as the replacement, and says that it takes Adaptive Card and MessageCard payloads.
- **The hosts of these addresses**: from what is known they end in `.logic.azure.com` or `.api.powerplatform.com`. The
  check accepts only these, over `https`. **Tried on 2026-12-29** with one real workflow, of the second kind
  (`….environment.api.powerplatform.com:443/powerautomate/…`): the address was accepted and the test message arrived in the
  channel. The first ending is still not confirmed. If a real address has another ending, the list is one constant to change.
- **Alternatives**: a Teams bot (needs an app registration and an approval, too much to warn a channel); e-mail through
  Azure Communication Services (a resource to create, against the spec's constraint).

## The place of an address

- **Decision**: `geo_info_from_ip_address()` in a query on the Log Analytics workspace. It returns `country`, `state`, `city`,
  `latitude`, `longitude`, for IPv4 and IPv6.
- **Rationale**: it is available in Azure Monitor, needs no new resource and no new permission. Microsoft says that it uses
  MaxMind's free GeoLite2-City data: the answer is not more precise than today's, only asked elsewhere.
- **It gives no network owner.** That is why FR-019 keeps the file.
- **Alternative rejected**: Azure Maps Geolocation returns only the country's ISO code, and needs an Azure Maps account.

## The server's own place

- **Decision**: the machine's metadata service, `compute/location`, gives the Azure region; a fixed table gives the
  coordinates of the region's city. A region that is not in the table gives no marker.
- **Rationale**: the address is local to the machine, so nothing leaves it.

## Registration and reputation

- **Decision**: Microsoft Graph, `GET /v1.0/security/threatIntelligence/hosts/{address}/reputation` and `…/whois`.
- **The open point of the spec is answered on paper**: Graph's `ipAddress` resource inherits `host`, and lists both
  "Get reputation" and "Get whoisRecord" among its methods. So the registration of an address is documented. It stays
  untried: if a real call answers "not found" for an address, the dossier says that Microsoft has no record.
- **Licence and permission**: Microsoft says the APIs are available to customers with a Microsoft Defender XDR or Microsoft
  Sentinel licence, with no separate licence. The permission is `ThreatIntelligence.Read.All`, of type application. A person
  gives it to the machine's identity; the guide has the commands.
- **Reputation**: a score from 0 to 100 and a class (unknown, neutral, suspicious, malicious), with the rules that matched.
- **Not available** in the US Government and China clouds: there the dossier has the note.

## The country code

- **Decision**: map the country's English name to its two-letter code with .NET's region list. No match: keep the name.
