# Quickstart: check that it works

A person runs these on a machine in Azure. The agent that wrote the code ran none of them.

1. **Teams.** In the Teams channel: **Workflows** → **Send webhook alerts to a channel** → copy the address. On the machine:
   `sudo xrc-alerts teams`, paste it. A test message must appear in the channel. If the command says that the address is not
   Microsoft's, report the address's host name (not the address): see [research](./research.md).
2. **The log.** `journalctl -u intrusion-sentinel -n 30` must say `alerts: on (teams)`.
3. **The mode.** `sudo xrc-perimeter on`. It prints what is refused. `sudo xrc-perimeter status` and
   `sudo /opt/intrusion-sentinel/IntrusionSentinel.Server azure check` must both say `azure-only: on`.
4. **Nothing leaves.** With a Telegram bot and a reputation key still set, the start-up log must name them as ignored. On the
   machine's firewall, allow going out only to Microsoft's service tags for one day: no alert and no page must fail.
5. **The map.** Open the monitoring page: the server's marker is in its Azure region; an address that attacked has a country.
6. **The dossier.** Without the Graph permission it must have the note that names it. After a person gives
   `ThreatIntelligence.Read.All` to the identity, it must have the registration and the reputation with the source `microsoft-ti`.
7. **Back.** `sudo xrc-perimeter off`: everything works as before.
