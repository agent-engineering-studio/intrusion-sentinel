# Changelog

All notable changes to Intrusion Sentinel are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.22.1] - 2027-01-01

### Fixed
- **An update keeps who may open the monitoring page.** `install.sh` wrote the page's list of addresses again at each run:
  without `DASHBOARD_ALLOW` it went back to the private networks, and who had been let in got `403 Forbidden`. Now the
  list and the port are kept in `/etc/intrusion-sentinel/page-network.env`, a file a person can read and edit, and the
  run says who may open the page. The first update copies them from the page's nginx site: nothing has to be given
  again. `DASHBOARD_ALLOW` is needed only to replace the list, and `DASHBOARD_ALLOW=default` goes back to the first one.
  A value that is not an address or a network is refused before anything changes, and a list open to every address gives
  a warning. If nginx refuses the page's site, the site is removed as before, and the list stays in the file.

## [0.22.0] - 2027-01-01

### Added
- **Lines from the attempts on Azure to the application** (specification 017). A person names the application's Azure
  regions (`azure regions set`, or the guided setup, which proposes them from the subscription). The map then shows a
  square in the city of each region and a faint dashed line from each diamond to the region of the component that was
  tried. No line ends at the machine, and none is guessed. Everyone who sees the map sees the regions; the names of the
  components never leave the watch. Without the setting the map has no lines, as before.
- **A guide to connect an application or an agent platform on Azure** ([docs/azure/platform.md](docs/azure/platform.md)):
  which door stopped a call, the firewall and `MCP_ALLOW`, the name and the certificate, production and staging, the
  private way, and a text to send to whoever manages Azure and the DNS.

### Changed
- **More cities on the map, each in its place.** An attempt whose address the log hides is put on its city also in the
  small towns where the data centres are, with the state or province the log gives. A name that repeats in a country
  without a state, or a city the program does not know, stays in the middle of the country. The positions come from
  GeoNames (CC BY 4.0).

### Fixed
- **`xrc-check` names the watch when it suggests `azure hosts add` and `azure init`.** For a further watch of Azure they
  were suggested without `--instance <name>`: completed as they were, they changed the main watch.

## [0.21.1] - 2027-01-01

### Added
- **The Azure resources, drawn** (`docs/azure/resources.md`, and a page of the website): which resources are needed on
  Azure and how to set each, with diagrams of the subscriptions, the logs, the network, the roles and the private way
  in. A summary diagram is in the README.

## [0.21.0] - 2027-01-01

### Changed
- **A quieter watch of Azure that says what is missing** (specification 016).
  - **The first seven days of a database server's logs.** With no history, every login was "a new origin": about 100
    High messages in three days on one real workspace, with one real attack among them. For 7 days from a server's
    oldest audit record, a login from a new origin is kept in the report (`details.learning`, Medium) and counted in
    **one summary a day**, which names every account that is not an application's identity. None of those logins is
    known to be yours. Refused logins, and refused logins that then got in, are said at once as before. The learning
    ends by itself; a gap in the logs does not start it again; a server with older logs is not learning at the upgrade.
  - **The guided setup knows every name of your own resources**: the name of each region of a Cosmos DB account, its
    Gremlin interface, and every endpoint of an AI account. They were reported as "unapproved host", Critical. The
    match stays exact. Where an Application Insights resource sends its telemetry is shown under Microsoft's platform,
    never under "yours": every organisation of the region sends there.
  - **`sudo xrc-check --request`** writes what the watches cannot read and what to ask of whom, the same gap once: a
    role where a workspace refuses the machine; a setting, and no role, where the logs are not in the workspace
    (Defender's continuous export, the SQL audit, the web firewall). The check says a refusal once for a watch
    (`REFUSED`) instead of once for each question.
  - **A source that is not expected in a workspace**: `azure sources off <source>` (and `on`, `list`). It is then not
    read, not a fault of the check, and the watch can be healthy; the report (`sourcesOff`), the answers to an AI
    agent and the check go on saying that nobody watches it there, and the check says when its logs arrive after all.
    The last source cannot be switched off. The guided setup asks, and leaves a source out only after a yes.

## [0.20.0] - 2026-12-31

### Changed
- **One MCP server for everything an installation watches** (specification 015). A machine that watched four
  workspaces answered on five MCP servers, each with its own address and key. Now the machine's own server answers for
  the machine and for every watch of a cloud on it: `intrusion_cloud_alerts` gives what every watch recognised in one
  answer (`watch` for one of them in full), and `intrusion_coverage` says what the installation watches, the machine
  with its guardians and each watch with its cloud. Both are read-only. The same answer is at `/api/cloud`. The server
  reads the report each watch writes at every reading: it holds no key of a watch and asks no cloud anything. A watch
  that stopped, never read or cannot be read is named, never left out. The answer is not shaped for Azure alone: a
  watch of another cloud, when there is one, fits the same tool.
- **A key that reads the machine now reads every watch on it**: the main key, the propose key and every read key. A
  program that was given a read key sees every workspace the machine watches.
- **No watch of Azure is published by itself any more.** The paths versions 0.18 and 0.19 wrote for each watch
  (`/azure-mcp/`, `/azure-mcp-<name>/`) are taken away from the site at the first run of the install, also without
  `MCP_ALLOW`; the addresses that may call and the certificate stay. An AI agent connected to one of those paths must
  be connected to `/intrusion-mcp/mcp` instead, with the machine's key. `xrc-check` no longer asks to publish each
  watch, and reports a path that is still there. On a machine with a site of your own on port 443, the blocks for
  `/azure-mcp/…` you added by hand are yours to remove: the install does not touch your site. An upgrade says all of
  this in a block that begins with `CHANGED:`.
- **An administrator of the monitoring page reads the watches too**, through the page's own key (`GET /api/cloud`). A
  viewer of the page does not.
- **No watch can be named `default`**: it is the id of the first watch in the answers.

### Not tried yet
- The one server on a real machine with real watches. The machine's service may not open the folder of the watches'
  settings, so the install lists the watches that are set up for it (`/var/lib/sentinel-toolkit/cloud-watches.tsv`):
  that the service reads that list on a real machine was not seen. Until this version is installed there is no list,
  and the answer says that the watches could not all be listed.

## [0.19.0] - 2026-12-31

### Changed
- **A database login from a new origin: one line for each account, and fewer false alarms** (specification 014). The
  message of the watch of Azure showed only the account and the address, so the same login on two database servers was
  two identical lines, and an application's own account was a serious alarm every time the cloud changed its address.
  Now the message has one line for each account, with its new addresses, the servers and the program, and ends with
  what to do. A login is no longer said in a message when the **same account** used another address of the same small
  network (256 addresses), first at least 7 days before and on two days or more, or when a person named the origin as
  the organisation's own. A login that was reported does not turn quiet later because its own network became known. Such a
  login is never dropped: it is in the report and in `intrusion_cloud_alerts`, with `known` (`same-network` or
  `approved`) and severity Low. "The address is a cloud's" is never a reason to stay silent: a network never used by
  that account, with nothing approved, is as loud as before.
- **No message of the watch of Azure has two lines alike**, whatever the rule: signals that would read the same are
  one line, which says how many they are. A message also stays short enough for the channel: what does not fit waits
  for the next one, where before a message too long was refused and tried again for ever.

### Added
- **`azure origins list | add | remove`** and **`Azure:KnownSqlOrigins`**: a person on the machine names the addresses
  or the networks the organisation's own database logins come from, also copied from a message with its dots in
  brackets. A network wider than /16 (IPv4) or /48 (IPv6), a name or a pattern is refused. No MCP tool and no key
  changes the list, only a person as root on the machine or through the guided setup; `intrusion_cloud_alerts` shows it (`knownSqlOrigins`).
- **The guided setup on Azure proposes the origins**: the addresses the organisation's resources leave from, in two
  groups asked apart (the organisation's own public addresses; those Azure shares among customers for web apps and
  container apps), and approves nothing before a yes.

### Not tried yet
- The new question to the workspace passes Microsoft's own parser; on Microsoft's engine it runs only in the workflow
  "Azure queries", and nobody has read a real workspace with it. The guided setup's question to Azure about the
  outgoing addresses was written from memory of Azure's property names and run only against a stand-in: on a real
  subscription it may find nothing, and then it says so and asks nothing.

### Changed
- **The guardians are installed on every machine** (specification 013). `sudo ./install.sh` with no list now installs
  a default set, in detection: fail2ban, CrowdSec (its bouncer off), Suricata, Falco, ModSecurity and the host audit.
  Before, a guardian was installed only when named with `--with`, and the guided setup on Azure named fail2ban alone:
  a machine that only watched Azure had nothing watching the machine itself. Nothing more is blocked and no port is
  opened; UFW is still never switched on.
- **An upgrade adds the guardians that are missing.** The first install of this version on a machine that exists lists
  the guardians of the default set it will add, then adds them. To keep one out, say so in the same run:
  `sudo ./install.sh --without suricata`.
- **`--with` now means "the default set and these"**: WireGuard, the egress filter, the decoys and `xrc-remediate` stay
  on request. A command that named guardians of the default set works as before.
- **The guided setup on Azure installs the same set** as any machine. On the template's 4 GB size Suricata is left out
  and said; the template's size does not change.
- **The Docker image and the lab keep their own list**, now given with `--only`.

### Added
- **`--without a,b`** leaves guardians out of the default set. The choice is kept on the machine with its day
  (`/var/lib/sentinel-toolkit/guardians-left-out.tsv`); `--with <name>` undoes it. Nothing is removed.
  `GUARDIANS_WITH` and `GUARDIANS_WITHOUT` do the same from the settings file.
- **`--only a,b`**: exactly this list, nothing remembered, for an image built once and started many times.
- **What a guardian needs is checked before it is installed.** Suricata is left out under 6 GB of memory
  (`--with suricata` installs it all the same), Falco on a kernel without BTF, ModSecurity without a working nginx.
- **A guardian of the default set that fails no longer stops the install**, whether its installation fails or its
  service does not start. The server and the other guardians are installed and started, and the install ends with
  **code 3** and a last line that says so. A guardian named with `--with` still stops the install, as before.
- **A guardian that is the organisation's own is left as it is** by a plain run: one of the default set that is on the
  machine and that the toolkit never set up is not configured and not started. This includes fail2ban: a plain run no
  longer starts a fail2ban that is installed and stopped. `--with <name>` sets it up.
- **Each outcome is said and recorded**: one line a guardian at the end of the install and in `xrc-check`, and
  `/var/lib/sentinel-toolkit/guardians.tsv` for the server. `intrusion_guardians` gains the statuses `left-out` and
  `unavailable`, `outcome`, `reason`, `leftOutSince` and the list `defaultSet`; `intrusion_posture` gives the reason
  with a `*-missing` finding and names the guardians a person left out in one finding, `guardians-left-out`.
- **`xrc-perimeter` names the guardians that fetch from outside Microsoft's services** (CrowdSec, Suricata's rules,
  the egress filter's lists), which the Azure-only mode does not cover.

### Security
- **Falco's own web server is switched off** in the configuration the toolkit writes, so that Falco listens on
  nothing. Not yet seen on a machine with Falco: check `ss -ltn` after the first install.

### Not tried yet
- The default set on a real machine: the tests run the install's functions with every guardian's own installer
  replaced. The 6 GB for Suricata are between the two sizes the guides name, not a measurement.

## [0.18.0] - 2026-12-31

### Added
- **The published site leads to the watches of Azure too** (specification 012). On a machine that watches Azure, the
  site the install writes on port 443 (`MCP_ALLOW`) served only the machine's own MCP server: an AI agent that asked
  "what happened in Azure" got the machine's `sshd` and `nginx`. The install now publishes every watch that is switched
  on, each on its own path (`/azure-mcp/`, `/azure-mcp-<name>/`), for the same addresses: only the watch's MCP server
  and its report, and each watch still asks for its own key. With no watch the site is unchanged. A run without
  `MCP_ALLOW` leaves the site as it is: after an upgrade, or after a watch is switched on, switched off or moved to
  another port, give `MCP_ALLOW` again. `xrc-check` names a watch that is on and not published, and reports as a fault
  a path of the site that still leads to a watch that is gone. Not tried on a real machine yet.

### Changed
- **With `MCP_ALLOW` kept in the install's settings file, the first upgrade publishes the watches of Azure.** A machine
  that gives `MCP_ALLOW` at every install (an `--env-file`) and has watches switched on gets their paths at the first
  install of this version, for the same addresses as before. The install says one line for each. Each watch still asks
  for its own key; to keep one out, switch it off.
- **The block printed for a site of your own names two paths for a watch of Azure**, its MCP server and its report,
  where the guide gave the whole service under `/azure-mcp/`: the rest of that service answers without a key.

### Fixed
- **The website of a fork names the fork.** The pages built in a copy of the repository said "clone", "download" and
  "Website" with the original's addresses. The build now writes the copy's own repository and site in its pages, and
  says at the foot of each page which repository it is a fork of. The files are the same in both; in the original
  nothing changes.

## [0.17.0] - 2026-12-31

### Added
- **Trials of an application on Azure, from the lab, with a permit**
  ([specification 010](specs/010-azure-lab/spec.md)). The lab can test what an application of yours on Azure and its web
  firewall stop, and whether the watch of Azure reports what passes: three hand-written scenarios for the rules a web
  request can cause, a scanner (Nuclei) and a web-firewall tester (GoTestWAF), both at fixed versions and with a list of
  checks kept in the repository. Outside `lab-01` a trial starts only with a permit, which an administrator who signed
  in with Microsoft Entra ID asks on the watching server's page (`Trials:Targets`, empty by default): the server asks
  Azure again for the role and writes who asked, for what and until when. The limits are in the code: 10 requests a
  second and 2000 for a trial on staging, 2 and 300 on production. No MCP tool is added, and an AI agent cannot ask for a
  permit or start a trial outside the lab. The application's host is also in the lab's `TRIAL_TARGETS`; the nginx
  location of the API must pass the caller's address (`X-Real-IP`). `make lab-check-trials` runs everything against `lab-01`. Proven against
  `lab-01` and with tests; not yet run against a real application. See
  [Test an application on Azure](docs/lab.md#test-an-application-on-azure).
- Guide [Protecting the machine on Azure](docs/azure/architecture.md): a diagram of every way in and out of the machine
  that watches, what closes each one, and a private way in for an application of yours through Azure Private Link. The
  private way is written from Microsoft's documentation and was not tried on a real subscription yet.
- **A key that only reads, for another program.** `sudo ./install.sh --read-key <id>` stores a key with the role `query`
  and an id of its own, for an agent platform or a SIEM; `--remove-key <id>` removes it alone. Before, such a key was
  written by hand in `/etc/intrusion-sentinel/env`. The main key is never the one to give to another program.
- [Protecting the machine on Azure](docs/azure/architecture.md) now says what holds behind a private endpoint: each key
  is counted alone, idle connections close before Private Link drops them, and a test from the lab is not judged through
  that way.

- **The install can publish the MCP server itself**
  ([specification 011](specs/011-private-way-in/spec.md)). On a server with no site of its own on port 443,
  `sudo MCP_ALLOW="<addresses>" ./install.sh` writes one nginx site that serves only what an AI agent calls under `/intrusion-mcp/` (the
  MCP server, the API, the agent-to-agent endpoint; not the monitoring page), only to the addresses and networks you name
  (never the whole internet), over HTTPS; every call still needs its key.
  `MCP_ALLOW=none` removes it, `MCP_CERT` and `MCP_CERT_KEY` name a certificate of yours, and `xrc-check` says what is
  published. Without `MCP_ALLOW` nothing changes. A site you already have on port 443 is never touched: the install
  prints the block to add to it, as before. The check of addresses (`TRUSTED_SOURCES` too) now refuses an IPv6 address
  with a colon alone at one end.
- **A private way in, in the Azure template.** `privateLink=true` (off by default) makes
  [`sentinel-vm.bicep`](deploy/azure/sentinel-vm.bicep) create the machine's side of Azure Private Link for port 443: an
  internal Standard load balancer and a Private Link service that only who has a role can find and where a connection
  waits for a person with the right to approve it, in an address range of their own (`privateLinkPrefix`). No public address, firewall rule or
  role comes with it. **Not tried yet on a real subscription**: see
  [A private way in](docs/azure/machine.md#a-private-way-in).

### Changed
- **The guides of each cloud have a folder of their own.** The three guides for Azure moved to
  [`docs/azure/`](docs/azure/README.md): `docs/azure.md` is now `docs/azure/connect.md`, `docs/azure-vm.md` is
  `docs/azure/machine.md`, and `docs/cloud-ai-attacks.md` is `docs/azure/ai-attacks.md`. On the website the old
  addresses send to the new ones. [Google Cloud](docs/google-cloud/README.md) and [AWS](docs/aws/README.md) have a
  page that says plainly that nothing is built for them yet.

## [0.16.0] - 2026-12-30

### Changed
- **The map of the monitoring page is no longer open: everyone signs in**
  ([specification 005](specs/005-entra-page-sign-in/spec.md)). This is a change people notice. Before, whoever reached
  the page saw the map, and only the other tabs asked for a user and a password. Now nothing is shown before signing
  in: who signs in sees the map (a viewer), an administrator also sees *Da sistemare* and *Stato server*. There is no
  setting that opens the map again. At the upgrade the account the page had becomes an administrator with the same
  password, and `install.sh` prints `CHANGED: the map of the monitoring page is no longer open`. A screen on a wall
  (`?view=map`) or a page embedded elsewhere now shows the sign-in. What to do: make an account for who must see the
  map only (`sudo xrc-page add <name> --viewer`), and set the administrator's password again when you can
  (`sudo xrc-page password <name>`), because the old one is kept in the weaker form nginx used. The keys of the MCP
  server and of the REST API work as before.
- **The server decides who reads what the page asks, not nginx.** The package's nginx site asks for no password of its
  own any more, and `/etc/nginx/sentinel-dashboard/` holds no `htpasswd`. `DASHBOARD_USER` and `DASHBOARD_PASSWORD` are
  now the page's first administrator; the password must be at least 10 characters.

### Added
- **Accounts for the page, with `xrc-page`.** `sudo xrc-page add <name> --viewer|--admin [--generate]`, `password`,
  `remove`, `list`, `status`. Two kinds: a viewer sees the map, an administrator everything. The accounts are in
  `/etc/intrusion-sentinel/page-users`, passwords hashed with PBKDF2-SHA256, readable by root and the service only. A
  session is a cookie that a script cannot read and that goes only over HTTPS; it lasts at most 8 hours
  (`Page:SessionHours`), is not renewed, and ends at the sign-out, at a restart of the service, and when the account is
  removed or its password changes.
- **Signing in to the page with Microsoft Entra ID**, for a virtual machine in Azure: `sudo xrc-page entra`. Who holds
  the Azure role *Virtual Machine Administrator Login* on the machine is an administrator of the page; every other
  account of the organisation sees the map. The page keeps no list of its own and no secret: the sign-in's answer is a
  token signed by Microsoft, and the role is read with the machine's own identity, which needs the role *Reader* on the
  machine. The role is read at the sign-in and again at most 30 minutes later; when Azure does not answer, the person is
  a viewer. With it on, a user name and a password are not accepted. When Microsoft's sign-in is broken:
  `sudo xrc-page entra off` on the server. See [docs/azure/connect.md](docs/azure/connect.md#signing-in-to-the-page-with-microsoft-entra-id).
  Tested with sign-in answers made in the tests; not yet turned on on a real machine.
- **Wrong passwords at the page's sign-in are slowed down.** After 5 in 15 minutes, by account and by address, the next
  ones are refused for 30 seconds, then twice as long each time, up to 15 minutes. Where fail2ban is installed, a jail
  `sentinel-page` bans for an hour an address with 10 refused sign-ins in 10 minutes, and the ban is in the log the
  toolkit reads.
- **The Azure-only mode: the toolkit's server calls no service outside Microsoft's**
  ([specification 004](specs/004-azure-only-mode/spec.md)). `sudo xrc-perimeter on` turns it on for every service of
  the toolkit on the machine, `off` turns it off, `status` says what it refuses. Off unless a person turns it on. With
  it on, Telegram, the public registry (RDAP), CrowdSec CTI, AbuseIPDB, GreyNoise, the services that locate the server,
  the download of the file of places (`xrc-geo update`) and the report to the abuse database (`report-abuseipdb`) are
  not called, even when a key of theirs is set; the start-up log names what is set and ignored. Every outgoing HTTP
  client of the server also refuses a host that is not Microsoft's, so the promise holds if a caller is forgotten. The
  alerts go to Microsoft Teams only. See [docs/azure/connect.md](docs/azure/connect.md#azure-only-mode-nothing-leaves-microsofts-services)
  and the table "What leaves the machine" in [docs/reference.md](docs/reference.md#7-the-azure-only-mode-optional).
- **In the mode, the places of the addresses come from your own Log Analytics workspace** (`geo_info_from_ip_address`):
  asked in the background, public addresses only, at most 200 in a query, kept 24 hours. The answer names its source,
  and says why when the workspace does not answer. The owner of a network still comes from DB-IP's file when a person
  put it on the machine, named as such.
- **In the mode, the server's own place on the map is the city of its Azure region**, read from the machine's own
  metadata and a table in the toolkit. No service is asked.
- **In the mode, the registration and the reputation of an address come from Microsoft's threat intelligence**
  (Microsoft Graph), read with the machine's identity. It needs the permission `ThreatIntelligence.Read.All`, which a
  person gives. Without it the dossier says which part is missing and what to give, and asks nobody else. Written from
  Microsoft's documentation: no real answer of Graph or of the workspace was available, and the mode was not yet turned
  on on a real machine.
- **`/healthz`, asked with a key, says `azureOnly` and `alertChannels`**, and `azure check` begins with one line that
  says whether the mode is on, what it refuses and where the alerts go. Names only, never a secret. `xrc-check` and
  `xrc-perimeter status` read the mode from each running service. In the mode the reverse DNS lookup of an investigated
  address is off unless a person turns it on, and `xrc-alerts` sends nothing to Telegram.

### Fixed
- **`azure check` says once that a source never reached the workspace.** A table or a column the workspace does not know
  was reported as a raw query error, once for each question of the source. Now one line, `MISSING`, names the source and
  what is not there, and `xrc-check` says what to do: send its logs to the workspace, or leave it out of `Azure__Sources`.

## [0.15.0] - 2026-12-30

### Added
- **The attempts on the application on Azure, on the page's map** ([specification 009](specs/009-azure-places/spec.md)).
  A second layer, with a look of its own: one mark for each address of the refused database logins, at the position Azure
  gives for it; one for each place of the requests, on its city or in the middle of its country when the log hides the
  address. Under the map, the same places as a list. The page says when a watch does not answer or cannot read a source.
  Nothing that who tried chose is shown. Each watch writes `places.json` next to its state; `GET /api/azure-places`
  reads them; `xrc-check` says whether the page reads each watch. The page was checked for its script and its placing of
  a place, not yet seen in a browser with real places.

## [0.14.0] - 2026-12-30

### Added
- **The watch of Azure reports attempts, not only what was obtained** ([specification 008](specs/008-refused-attempts/spec.md)).
  Three rules: `refused-sql-logins` (logins to a database server refused more than 10 times in an hour, critical when one
  of those addresses also got in), `exploring-requests` (from one place, more than 20 requests refused by protected
  functions on at least 5 different addresses, with how many of its requests the same functions answered) and
  `request-sql-injection` (a form of SQL injection in the address of a request, with whether one was answered or slow).
  New settings: `Azure:SqlRefusedLogins`, `Azure:RefusedRequests`, `Azure:RefusedPaths`, `Azure:KnownPlaces`,
  `Azure:DisabledRules`. Tested on Microsoft's query engine with invented rows; not yet read from a real workspace.

### Fixed
- **`deploy/azure/setup.sh` stopped at "Your sign-in"** with "no organisation id came back", on a real sign-in. The
  Azure command line writes a list of two values on two lines, and the setup read them as one line of two columns. It
  now asks for one row.
- **`deploy/azure/setup.sh` on a machine that reads the logs with an identity made for it** asked the reader's role for
  the machine's own identity, which that watch does not use. It now reads which identity the watch on the machine names,
  and uses that one for the role and for a new watch.

### Added
- **`deploy/azure/setup.sh` sets up several workspaces in one run**: answer `2,5` to the list. One workspace is one
  watch, with its own approved hosts, key and port; the reader's role is asked on each. A workspace the machine watches
  already keeps its settings and its key. At the end it sends a test message to the alert channel and says whether it left.

### Changed
- **`deploy/azure/setup.sh` asks less and shows names.** The lists show the name of a workspace with its group and its
  subscription, never ids and paths. A machine that exists is chosen from a list read from Azure: a name is typed only
  for a new machine. The name of the application in the messages is asked only when the machine has no watch yet.

## [0.13.0] - 2026-12-29

### Added
- **A complete setup on Azure after one sign-in**: `az login`, then `deploy/azure/setup.sh`. It asks Azure which
  subscriptions, workspaces and resources there are and what your sign-in may do, asks you only for decisions, creates the
  machine after showing what it would create, installs Intrusion Sentinel on it with no port open, and starts the watch.
  It never tells you to run a command or to edit a file. What your sign-in may not do it writes in one request for an
  administrator, and goes on. Not tried yet on a real subscription: [the setup](docs/azure/connect.md#the-setup-sign-in-start-it-answer).
- **The approved hosts are found, not typed.** The setup places each host the application called against the host names
  Azure gives for your resources: yours (the same name, character by character), Microsoft's platform, not placed,
  internal. It proposes the first two, marks a resource created in the last 30 days, and approves nothing before a yes.
- On the machine: `azure init` writes the settings of a watch, and `azure hosts list|add|remove|set|propose` keeps the
  approved hosts numbered, so that nobody writes `Azure__ApprovedHosts__N` by hand.
- `sudo xrc-check` says whether the setup is whole, and for each part that is off, why and what fixes it. Every install
  ends with it: an install that stopped half-way no longer looks finished.
- An AI agent can ask **which abuse reports there are to send**: the MCP tool `intrusion_abuse_reports` and
  `GET /api/abuse-reports` list the attackers of the period with their network, the abuse desk, whether the report can be
  sent and whether the address made real connections. Read-only, with a key that may only read. Sending, alone or after a
  person looked, is decided in the agent: [the list of abuse reports](docs/reference.md#the-list-of-abuse-reports-for-an-agent).

### Changed
- [A machine on Azure](docs/azure/machine.md) now says everything the template writes (system, size, disk, network, firewall
  rules, identity, alert, cost) and who signs in to what, and how.

## [0.12.1] - 2026-12-29

### Changed
- The alerts on Microsoft Teams were tried with a real workflow (an address that ends with `.api.powerplatform.com`): the
  test message arrives.

### Fixed
- `install.sh` stopped half-way on a server without ModSecurity (for example `--with fail2ban` alone): the monitoring page's
  nginx site named the WAF, which an nginx without that module refuses, and the commands that come after (`xrc-alerts`,
  `xrc-geo`, the start of the service) were not installed. The site now names the WAF only when its module is there. The
  reason nginx gives is shown too: it was read after the site had been removed, so it said that all was well. If an install
  of yours ended with "dashboard: nginx -t fails", run the new `install.sh` again.

## [0.12.0] - 2026-12-29

### Added
- The alerts can go to a channel of **Microsoft Teams**, instead of Telegram or next to it: `sudo xrc-alerts teams` asks the
  address of a workflow of the channel (Teams Workflows, "Send webhook alerts to a channel"), or `TEAMS_WORKFLOW_URL` at
  install. The text is sent as plain text, so nothing a log carried becomes a link or a mention; the address is a secret,
  never logged; only an address of Microsoft's workflow hosts is accepted. `xrc-alerts test` says the outcome of each
  channel, `xrc-alerts off teams` removes one. Not tried yet with a real workflow:
  [the alerts](docs/reference.md#6-alerts-on-the-phone-telegram-optional).

### Changed
- The service's log says which alert channels are on: `Alerts: on (teams)`, `on (telegram, teams)`, or `OFF`.

## [0.11.0] - 2026-12-29

### Added
- Guide [Attacks on a cloud AI platform](docs/azure/ai-attacks.md): hijacked AI endpoints, with example queries for Azure, what to do
  and a prevention checklist.
- **Experimental:** the `azure` mode, a second service that reads the logs of an application on Azure from its Log Analytics
  workspace every minute and sends the alerts to Telegram: calls to hosts nobody approved, to internal addresses or without
  encryption, unapproved databases, too many configuration changes, new database logins, serious Defender alerts, SQL
  injection seen by the web firewall, and sources that cannot be read or fell silent. It only reads. One MCP tool,
  `intrusion_cloud_alerts`, `GET /api/cloud`, and `azure check` to test the connection. Confirmed on a real
  workspace for Application Insights only. Guide: [Connect Azure](docs/azure/connect.md).
- The queries of the `azure` mode, and the examples in the guide, are checked by Microsoft's KQL parser in every test run, and the
  queries also run on its engine, the Kusto emulator, in the workflow `Azure queries`:
  [how it is tested](docs/azure/connect.md#how-it-is-tested).
- `install.sh` also installs `intrusion-sentinel-azure.service`, switched off.
- [`private/`](private/README.md): empty templates for the files an organisation keeps to itself (the request to the owner of the
  Azure subscription, the commands to create the machine, an incident record and its indicators). Git publishes only the
  templates and ignores everything else in that directory.
- The `azure` mode can watch more than one workspace from the same machine, for example production and staging: one instance
  for each, `intrusion-sentinel-azure@<name>`, with its own key, port and state:
  [more than one workspace](docs/azure/connect.md#more-than-one-workspace).
- **Experimental:** a template that creates the Azure virtual machine for the `azure` mode, closed to the internet, with an
  alert by e-mail to one address or more when it stops: [A machine on Azure](docs/azure/machine.md). Tried on one real
  subscription: the creation, the alert and a terminal through Azure Bastion with an SSH key. With `entraLogin=true` people
  sign in with their Microsoft Entra ID account instead of a shared key: tried too, through Bastion's free tier, once a
  person had given the login role.

### Fixed
- The queries of the `azure` mode (never in a release) and five examples in the guide could not run: `first` and `last` are
  reserved in KQL, and `top` sorts by one column only. If you copied an example from the guide, copy it again.
- The `azure` mode could not sign in on some Microsoft Entra tenants (`AADSTS500011`): it now asks for the token by the API's older
  name. A refused sign-in also shows Entra's error code.

## [0.10.0] - 2026-12-27

### Changed
- A ban a person decided is lifted only by a person. An agent's `unblock` still removes at once a ban the agent decided alone;
  if a person decided one of the bans on the address (its network's, one put by hand, one approved), the request waits for
  `sudo xrc-actions approve <id>`, which lists every ban it removes. The root executor checks it on the bans CrowdSec really
  has. If CrowdSec does not answer, the request waits. Nothing to do on upgrade: bans in force follow the new rule.

### Added
- `make lab-check-bans`: checks the rule above in the lab.

### Fixed
- Removing the ban of one address (`unblock`, `xrc-actions undo`, `off --undo-all`) also removed the ban of its whole network and
  any other ban on that address. Now only the ban named goes.
- `xrc-actions approve` applies only what it showed: a request changed while the person reads is refused. Text from the web
  service can no longer add lines or control characters to the terminal, and an address is kept in one spelling, without an
  IPv6 zone.
- More than five requests in ten seconds stopped the unit that starts the actions' executor: from then on an action waited up to
  five minutes, until the unit was restarted. The upgrade restarts it.
- A second `unblock` of an address banned again answered with the first one, already finished, and did nothing.
- The documents say what an AI agent can really do alone. README and RESPONSIBLE_USE.md promised that a person approves
  every change, and the guide to connect Claude called the main key a "read key"; since the agents' actions exist, the main
  key can also block an attacker's address for a limited time. For an AI that must not act, use the propose key: the
  installation guides now create it.

## [0.9.5] - 2026-12-26

### Added
- Decoys, optional (`install.sh --with falco,decoys`): up to three files that look like forgotten secrets, and a few web paths no
  page links. Whoever reads a decoy file raises a critical alert (`DecoyAccess`), said on Telegram beyond the hourly cap, also
  when the reader is a trusted administrator. A request for a decoy page makes its address targeted, never dangerous.
  restic and borg may read the files; other backup programs go in `DECOY_READERS`. `xrc-decoys status` and
  `xrc-decoys remove`. Without the option nothing changes.
- Lab: a scenario that shows both decoys.
- For contributors: specifications with Spec Kit, a constitution with the project's principles, the skills `new-detection`
  and `release`, and two read-only reviewer agents. `CLAUDE.md` now names all three MCP tools that can write.

### Changed
- Monitoring page: the table no longer fills up with addresses at 0 attempts. The noise that was only refused by the
  firewall or only noticed by a guardian is hidden behind a button that says how many there are (*mostra N senza
  tentativi*); the numbers above and the counts still include it. Targeted and dangerous addresses are always listed,
  and an address with no attempts shows a dash instead of 0.

## [0.9.4] - 2026-12-24

### Added
- Alerts on the phone for the critical signs on the host that no address explains: what the audit finds (an SSH key, an
  account or a job added, a second root…), a guardian that stays stopped, a critical Falco alert of unknown origin (a
  miner, logs cleared). Before, they were only on the page. After the upgrade, the signs already there are said once.
- Monitoring page: the table shows each address's coordinates next to its city, noise included.

### Fixed
- Alerts: a break-in is always said. The server COMPROMISED, an incident and an address that got in no longer wait for
  the cap of 10 messages an hour: with the hour already full of attacks they were marked as said and only counted in
  "… and N more", so an attacker could hide a break-in behind noise.
- Upgrading from 0.8.0 or earlier: the addresses lost their city and coordinates, and left the map, because the kept
  `appsettings.Production.json` still named the geolocation databases in the old folder; the egress log had the same
  problem. `migrate-names.sh` now updates those paths, also on a host already upgraded to 0.9.0-0.9.3: run
  `install.sh` again.
- Monitoring page: when the geolocation database is missing the page says so, instead of showing no places.

## [0.9.3] - 2026-12-23

### Changed
- README, RESPONSIBLE_USE.md, CONTRIBUTING.md and the AI agents guide no longer say who holds Cyber Verification
  Program access or at what level: the rules are written for anyone who works on the project with such access.

### Added
- README and lab guide: new screenshots and animations from the lab, in English, with the new logo: the monitoring
  page, the attack console during the full night, and the map's filters.

### Fixed
- Monitoring page: clicking an address on the map now also shows its coordinates, next to the city and the country.

### Removed
- Screenshots that showed a person's name, a work e-mail address, the old brand or the real place of a test machine.

## [0.9.2] - 2026-12-23

### Added
- The Intrusion Sentinel logo: in the README, on the website (header and favicon) and on the monitoring page. The
  files, for light and dark backgrounds, are in `docs/images/loghi/`.
- README: a short section on Anthropic's Cyber Verification Program and how Intrusion Sentinel follows what it asks.

### Fixed
- Upgrading from 0.8.0 or earlier with the VPN: `migrate-names.sh` no longer stops the one-shot units the VPN requires
  (`vpn-init`, `egress-sets`), it only renames them. Stopping them took the VPN down until the installer reached it,
  and with it an SSH session that came in through the VPN, which could cut the upgrade off halfway. The VPN now stays
  up; the installer still restarts it once, in under a second, as every `install.sh --with wireguard` does.

## [0.9.1] - 2026-12-23

### Fixed
- Upgrading from 0.8.0 or earlier with the VPN's egress filter: `migrate-names.sh` now also renames the block page
  (`/var/www`) and the run-time folders (`/run`), rewrites every toolkit file under `/etc` (unbound, rsyslog and
  sysctl included), and restarts rsyslog, unbound, fail2ban and Falco. Before, the VPN's resolver kept the old
  paths and the egress log kept going to the old file. Tested on a 0.8.0 host with CrowdSec, Suricata, ModSecurity,
  WireGuard, the egress filter, audit and remediation.

### Added
- `make lab-isolation-check`: checks that `lab-01` and Metasploit are only on internal networks and cannot reach the
  internet. The CI checks the compose file on every pull request.

### Changed
- Agents working on the repository: Claude Code's Bash sandbox is on (writes only in the repository and the .NET
  caches, network only to NuGet and GitHub), transcripts are kept 90 days, and the scope guard checks only commands
  that can open a connection, so a link in a commit message or a PR is no longer refused.
- `docs/ai-agents.md`: the CVP requirements already in force (phishing-resistant MFA, no API keys) and the deadlines
  for reporting an incident. `docs/connect-claude.md`: the logs Claude reads are personal data.

### Added
- `CLAUDE.md`, a guide [AI agents on this project](docs/ai-agents.md) and shared Claude Code settings: agents that
  work on the repository run in a sandbox, reach only the lab, and never write exploits or offensive tools. How
  Anthropic's Cyber Verification Program relates to the project is stated in the README and in RESPONSIBLE_USE.md.

## [0.9.0] - 2026-12-22

### Changed
- **New technical names.** The service is `intrusion-sentinel` (was `xrcopilotlab-intrusion-mcp`), and so are its
  folders (`/opt`, `/etc`, `/var/lib`), its system user and the release packages; the other units and folders start
  with `sentinel-` (was `xrcopilotlab-`); the C# projects are `IntrusionSentinel.*`. The `xrc-*` commands keep their
  names. **Upgrading keeps everything:** `install.sh` first runs `migrate-names.sh`, which renames the old folders,
  files, units and user in place and rewrites the toolkit's own configuration files, so keys, settings, records and
  decisions carry over. The test lab starts from scratch: `make lab-reset`, then `make lab-up`.
- Intrusion Sentinel is a standalone project, no longer a GitHub fork; NOTICE keeps the attribution to Hevolus Srl.
- A short README and a simpler website, with four guides: Install, Connect Claude (Claude Code and Claude Desktop, with
  an example configuration), The test lab, The VPN. The full technical reference moved to `docs/reference.md`.
- The monitoring page, the services and the messages say *Intrusion Sentinel* and *the AI agent*; new default logo.
- The lab's test account uses a new password.

### Removed
- Deployment files and guides tied to one specific setup (cloud deployment, a hosting provider's VPS, design notes).

### Fixed
- The server image builds with the .NET 11 SDK (`global.json` allows the latest major SDK).

## [0.8.0] - 2026-12-22

The first release of **Intrusion Sentinel**, built on Apache-2.0 code by Hevolus Srl (see NOTICE).

### Changed
- **Licence: Apache-2.0.** The code is now open source under the Apache License 2.0 (it was PolyForm Noncommercial
  1.0.0). See [LICENSE](LICENSE) and [NOTICE](NOTICE).
- The project is called **Intrusion Sentinel** and the README talks about any AI agent or MCP client. Technical names
  (service, paths, packages, `xrc-*` commands) are unchanged, so existing installations keep working.

### Added
- **Responsible use of the attack lab** ([RESPONSIBLE_USE.md](RESPONSIBLE_USE.md)): the request flood runs only
  against `lab-01`; an external server can be tested only if listed in `EXTERNAL_TARGETS`, with the owner's written
  authorisation confirmed in the console; every arming, refusal and run is written to an audit log.
- **Security policy** ([SECURITY.md](SECURITY.md)) with private vulnerability reporting.
- Project files for contributors: [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), issue
  and pull-request templates, Dependabot.
- **Releases** built by CI: self-contained packages for `linux-x64` and `linux-arm64` with `SHA256SUMS`, and the server
  image on GitHub Container Registry.
- OpenSSF Scorecard analysis.
- **AI-driven attacks:** detection of attacks run by AI agent frameworks and of probes for AI assistants' files, shown
  apart on the map and in the list; seven Falco rules for the minutes after an intrusion.
- **Investigation of an address:** network owner, known actors, an investigation file, and a block decided by a person.
- **Agent actions and A2A:** external agents can ask for the actions of an investigation; a root executor applies
  them within the limits the customer chose.
- **Fixes:** a catalogue of fixes proposed over MCP or REST (role `propose`) and decided on the server with
  `xrc-remediate`, with verification and automatic rollback.
- **Threat levels** per address (noise, targeted, dangerous) with a structured explanation.
- **Egress filter** (`egressfilter`, `xrc-egress`) and outbound blocks, hooked to the VPN.
- **Host audit:** accounts, SSH keys, what starts by itself, updates, firewall rules, TLS, Docker containers, and the
  check of approved advice.
- **Alerts on Telegram** for dangerous addresses, compromised servers and incidents.
- **Trusted sources** and maintenance windows; per-installation page title and logo.
- Monitoring page in three tabs, with the public map and the protected tabs behind a user and password.

### Fixed
- The Docker lab starts on a fresh volume (the propose key was given to `install.sh` before the main key existed).
- The attack console's Metasploit RPC password is generated by `make lab-up` instead of a fixed default.
- A shared ten-second read of the logs instead of re-reading everything at every question.
- Many fixes to remediation, CrowdSec bouncer, egress filter, geolocation and threat levels: see the history.

## [0.7.2] and earlier

Earlier versions were released by Hevolus Srl, before Intrusion Sentinel became its own project.

[Unreleased]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.22.1...HEAD
[0.22.1]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.22.0...v0.22.1
[0.22.0]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.21.1...v0.22.0
[0.21.1]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.21.0...v0.21.1
[0.21.0]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.20.0...v0.21.0
[0.20.0]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.12.1...v0.13.0
[0.12.1]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.12.0...v0.12.1
[0.12.0]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.9.5...v0.10.0
[0.9.5]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.9.4...v0.9.5
[0.9.4]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.9.3...v0.9.4
[0.9.3]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.9.2...v0.9.3
[0.9.2]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.9.1...v0.9.2
[0.9.1]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/agent-engineering-studio/intrusion-sentinel/compare/v0.7.2...v0.8.0
