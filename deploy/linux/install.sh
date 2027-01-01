#!/usr/bin/env bash
# Installs the intrusion MCP server on a Debian/Ubuntu host that already runs fail2ban.
# Run from the unpacked tarball, as root:  sudo ./install.sh
# The key is asked on the terminal (or read from INTRUSION_MCP_API_KEY, for an unattended install) and only its
# SHA-256 is stored; the clear key is the one to give to the AI agent.
#
# Idempotent: running it again (the same version or a newer one) gives the same result as a first install. It keeps
# the key, the customer's appsettings.Production.json and the geolocation file, replaces the program and restarts the
# service. A second run with nothing changed changes nothing but the restart.
#   --no-start   install and enable the service without starting it (an image build, where systemd is not running yet)
#   --new-key    replace the stored key (asked again, or INTRUSION_MCP_API_KEY): the old key stops working; a
#                propose key stays
#   --propose-key
#                store (or replace) a second key, with the propose role: it may read and propose fixes, never decide
#                them (for Claude Desktop through mcp-remote). Asked on the terminal, or read from
#                INTRUSION_MCP_PROPOSE_KEY (which alone is enough, without the option); only its SHA-256 is stored
#   --read-key ID
#                store (or replace) a key that only reads (role query), with an id of its own, for another program: an
#                agent platform, a SIEM. Never give such a program the main key. Asked on the terminal, or read from
#                INTRUSION_MCP_READ_KEY; only its SHA-256 is stored. The id is 2 to 31 characters: a lowercase letter,
#                then lowercase letters, digits or hyphens (my-platform)
#   --remove-key ID
#                remove the read key with this id: it stops working when the service restarts. The other keys stay
# The guardians. A run that names none installs the default set, in detection mode (guardians.sh, idempotent):
# fail2ban, crowdsec, suricata, falco, modsecurity and audit. An upgrade adds the ones that are missing, and says which
# before it changes anything. A guardian that cannot run on this machine (too little memory for suricata, a kernel too
# old for falco, no nginx for modsecurity) is left out and said; one whose installation fails does not stop the others,
# and the install then ends with code 3. The outcome of each is in /var/lib/sentinel-toolkit/guardians.tsv.
#   --without suricata,modsecurity
#                leave these out of the default set. Remembered (/var/lib/sentinel-toolkit/guardians-left-out.tsv):
#                later runs that say nothing leave them out too. Nothing is removed: one that is installed stays
#   --only fail2ban,falco
#                exactly these, and nothing remembered: for an image built once and started many times (the Docker
#                image, the lab). Not together with --with or --without
#   --with wireguard,egressfilter,remediation,decoys
#                the default set and these. Naming a guardian of the default set installs it also where it was left
#                out, or where the machine is under suricata's memory, and forgets that it was left out. A guardian
#                named here stops the install if it fails.
#                wireguard is the customer's VPN (VPN_ENDPOINT, VPN_SUBNET, VPN_PORT, VPN_LAN, VPN_DNS: see guardians.sh),
#                whose users the customer adds with xrc-vpn; egressfilter filters what goes out through that VPN
#                (needs wireguard with VPN_EGRESS=on): a resolver with a threat list, malicious networks in the
#                firewall, a block page, observing until a person approves blocking with xrc-remediate: xrc-egress; audit is the toolkit's own look at the host itself, as
#                root and read-only (accounts, SSH keys, what starts by itself), against a baseline: xrc-audit;
#                remediation is xrc-remediate, with which a person on the host approves (or rejects) the fixes agents
#                and SOC analysts propose: only catalogue fixes, applied by fixed code, nothing applies a fix by itself
#                (a boot-time unit only puts back the lockout fixes a reboot left on trial);
#                decoys (needs falco) puts a few fake secrets on the server and a few web paths nobody links: whoever
#                reads one is said at once, on Telegram too: xrc-decoys status, xrc-decoys remove
#   --env-file FILE
#                read the settings below (and the keys, the dashboard's user and password, the VPN's, the alerts') from
#                a file of KEY=value lines, root's only (chmod 600): the way to give secrets without the command line or
#                the shell's history. See install.env.example. A variable already in the environment wins over the file
#   --no-dashboard
#                do not publish the monitoring page (dashboard.sh: nginx on port 8471, HTTPS, internal network only; everyone
#                signs in, DASHBOARD_USER and DASHBOARD_PASSWORD are its first administrator; more with sudo xrc-page)
# The server's public address for the AI agent, optional, from the environment (sudo -E or VAR=… sudo ./install.sh):
# written to /etc/intrusion-sentinel/site.env, kept by later runs that give none (remove the file to forget it).
#   PUBLIC_URL      the address the AI agent uses, on the customer's domain, published by their nginx with TLS
#                   (https://sentinel.example.com/intrusion-mcp); without it, a test tunnel or none.
#   SITE_TITLE      the monitoring page's title (default: Intrusion Sentinel), at most 60 characters
#   SITE_LOGO       an image file (svg, png, webp, jpg) for the page's logo: copied to /etc/intrusion-sentinel/
#   TRUSTED_SOURCES the addresses and networks the administrators work from, separated by spaces or commas: IPv4/IPv6
#                   addresses or CIDR networks (TRUSTED_SOURCES="203.0.113.10 10.88.0.0/24 192.168.10.0/24"). Never
#                   attackers, never on the map: their activity is shown apart as administration. TRUSTED_SOURCES=none
#                   forgets them. With CrowdSec installed they are also its whitelist
#                   (/etc/crowdsec/parsers/s02-enrich/sentinel-trusted.yaml, with the VPN's networks, the networks
#                   behind its routers and loopback; also an allowlist on CrowdSec 1.6.8+): CrowdSec takes no new
#                   decision against them, and switching the bouncer on removes the ones it had already taken.
#   CROWDSEC_BOUNCER_COMMUNITY
#                   off (default) or on, with --with crowdsec: whether CrowdSec's firewall bouncer, once switched on by
#                   an approved fix (xrc-remediate approve, crowdsec-enable-bouncer), also blocks the community blocklist
#   Each is kept by later runs that do not give it.
# The MCP server and the API published by the package itself (mcp-site.sh), for a machine with no site of its own:
#   MCP_ALLOW       who may reach /intrusion-mcp/ on port 443, over HTTPS: addresses or networks as in TRUSTED_SOURCES,
#                   never the whole internet (MCP_ALLOW="10.90.1.0/27"). The key is still asked of every call.
#                   MCP_ALLOW=none removes the site. Not given: the site is left as it is. Nothing is published when
#                   another site already listens on port 443: the block to add to it is printed instead.
#                   One server for everything: it answers for the machine and for every watch of a cloud on it
#                   (intrusion_cloud_alerts), with the machine's keys. No watch has a path of its own: the paths an
#                   earlier version published (/azure-mcp/, /azure-mcp-<name>/) are taken away at the first run
#   MCP_CERT, MCP_CERT_KEY
#                   the files of a certificate you hold and of its key, both or neither; without them the machine's own
#                   self-signed certificate
# Alerts on the phone (Telegram) for a new dangerous address, a COMPROMISED server, a new incident or a critical sign on the host: off until
# sudo xrc-alerts telegram (asks the bot's token, hidden, and finds the chat); xrc-alerts test, status, off. Or, without
# asking, from the environment or the --env-file (written to /etc/intrusion-sentinel/alerts.env, 0640):
#   TELEGRAM_BOT_TOKEN  the bot's token (@BotFather), with TELEGRAM_CHAT_ID; TELEGRAM_BOT_TOKEN=none switches them off
#   TELEGRAM_CHAT_ID    the chat the alerts go to (a number; sudo xrc-alerts telegram finds it the first time)
#   TEAMS_WORKFLOW_URL  the address of a Microsoft Teams workflow of the channel (a secret; sudo xrc-alerts teams asks
#                       it hidden), or none. With Telegram also set, the alerts go to both
#   ALERTS_LANGUAGE     it (default) or en
#   ALERTS_PAGE_URL     the monitoring page's address, added to each message (https://…), or none
# Investigations of an address (intrusion_investigate, the page's «Indaga»): passive public sources only, asked only for
# the address being investigated. Written to /etc/intrusion-sentinel/site.env (0640), kept by later runs:
#   INVESTIGATION_CROWDSEC_CTI_KEY, INVESTIGATION_ABUSEIPDB_KEY, INVESTIGATION_GREYNOISE_KEY
#                       the free keys of the reputation services (each receives the address); none removes one
#   INVESTIGATION_RDAP  on (default) or off: the internet registry (who owns the network, where abuse goes)
#   INVESTIGATION_REVERSE_DNS on (default) or off: the address's name
# What external agents may do after an investigation (intrusion_act, POST /api/actions; xrc-actions on the server):
# always the highest protection, nothing to set. The main key (the one the AI agent uses) may ask; alone an agent may
# keep an attacker's original log lines and ban ONE attacker address (targeted or dangerous, seen in the last 24 hours,
# never trusted) for at most 7 days, and remove such a ban; each is said on Telegram with its undo. Network bans, abuse
# and AbuseIPDB reports always wait for sudo xrc-actions approve. Emergency stop: sudo xrc-actions off --undo-all.
#   ABUSE_REPORT_SIGNATURE  who signs the abuse reports agents send (name, company, contact; one line), or none.
#                           Written to site.env (0640), kept by later runs
# The decoys (--with decoys), kept by later runs; never a file already on the server:
#   DECOY_READERS   programs that read every file by trade (a backup, an indexer), by full path, separated by spaces or
#                   commas: they do not set the decoys off. restic and borg are there already. none forgets yours
#   DECOY_WEB_PATHS the web paths (/old-shop/ /db-export.json), in place of the three of the toolkit; none switches them
#                   off. Choose paths your sites do not have
# Every run records, as root, when it ran and the files it wrote (/var/lib/sentinel-toolkit: maintenance.log,
# managed.tsv): the toolkit does not report its own units, nor Falco's alerts on its own accounts and sudoers rule, as an
# intruder's.
# The server's place on the map is found automatically from its public IP (geolocated); nothing to configure.
set -euo pipefail

# read-keys: begin
# The numbers of the keys with this id in $ETC_DIR/env, one a line.
key_numbers() { sed -n "s/^ApiKeys__Keys__\([0-9][0-9]*\)__Id=$1[[:space:]]*\$/\1/p" "$ETC_DIR/env" 2>/dev/null || true; }
# The number of the read key with this id (3 or more), or nothing.
key_index() {
  local n
  while IFS= read -r n; do if (( 10#$n >= 3 )); then echo "$n"; return 0; fi; done < <(key_numbers "$1")
  return 0
}
# The number of a key with this id that is not a read key (0 to 2, written by hand), or nothing.
low_key_index() {
  local n
  while IFS= read -r n; do if (( 10#$n < 3 )); then echo "$n"; return 0; fi; done < <(key_numbers "$1")
  return 0
}
# The first number from 3 that no key uses: 1 is the propose key, 2 was the act key of an earlier version.
free_key_index() {
  local n=3
  while grep -q "^ApiKeys__Keys__${n}__" "$ETC_DIR/env" 2>/dev/null; do n=$((n + 1)); done
  echo "$n"
}
# An id of a read key: never one the toolkit uses itself, the page's key included (Page:KeyId, if it was changed).
valid_key_id() {
  local LC_ALL=C
  [[ "$1" =~ ^[a-z][a-z0-9-]{1,30}$ && "$1" != propose && "$1" != dashboard && "$1" != platform ]] || return 1
  local etc="${ETC_DIR:-/etc/intrusion-sentinel}"
  ! grep -qsh "^Page__KeyId=$1[[:space:]]*\$" "$etc/env" "$etc"/*.env
}
# True when another key (not number $2) already has this SHA-256, in the service's keys or the page's: a read key is
# never a copy of another. Compared as the server does: any case, spaces at the end ignored.
hash_in_use() {
  [[ -n "$(cat "$ETC_DIR/env" "$ETC_DIR/dashboard.env" 2>/dev/null | grep -v "^ApiKeys__Keys__${2}__" | grep -i "Hash=$1[[:space:]]*\$" || true)" ]]
}
# read-keys: end

START=1
READ_KEY=""
REMOVE_KEY=""
NEW_KEY=0
PROPOSE_KEY=0
DASHBOARD=1
WITH=()
WITHOUT=()
ONLY=()
ONLY_GIVEN=0
ENV_FILE_IN=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-start) START=0 ;;
    --new-key)  NEW_KEY=1 ;;
    --propose-key) PROPOSE_KEY=1 ;;
    --read-key|--remove-key)
      [[ $# -ge 2 ]] && valid_key_id "$2" || { echo "$1 needs an id: a lowercase letter, then lowercase letters, digits or hyphens (2 to 31), not propose, dashboard or platform" >&2; exit 2; }
      if [[ "$1" == --read-key ]]; then READ_KEY="$2"; else REMOVE_KEY="$2"; fi; shift ;;
    --no-dashboard) DASHBOARD=0 ;;
    --env-file) [[ $# -ge 2 ]] || { echo "--env-file needs a file" >&2; exit 2; }; ENV_FILE_IN="$2"; shift ;;
    --env-file=*) ENV_FILE_IN="${1#--env-file=}" ;;
    --with)     [[ $# -ge 2 ]] || { echo "--with needs a list, e.g. --with wireguard,decoys" >&2; exit 2; }; IFS=, read -ra WITH <<< "$2"; shift ;;
    --with=*)   IFS=, read -ra WITH <<< "${1#--with=}" ;;
    --without)  [[ $# -ge 2 ]] || { echo "--without needs a list, e.g. --without suricata" >&2; exit 2; }; IFS=, read -ra WITHOUT <<< "$2"; shift ;;
    --without=*) IFS=, read -ra WITHOUT <<< "${1#--without=}" ;;
    # An empty list is a list: an image built with no guardian at all.
    --only)     [[ $# -ge 2 ]] || { echo "--only needs a list, e.g. --only fail2ban,falco" >&2; exit 2; }; IFS=, read -ra ONLY <<< "$2"; ONLY_GIVEN=1; shift ;;
    --only=*)   IFS=, read -ra ONLY <<< "${1#--only=}"; ONLY_GIVEN=1 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

APP_DIR=/opt/intrusion-sentinel
ETC_DIR=/etc/intrusion-sentinel
SERVICE=intrusion-sentinel
UNIT=/etc/systemd/system/$SERVICE.service
USER_NAME=intrusion-sentinel
HERE="$(cd "$(dirname "$0")" && pwd)"
NEW_VERSION="$(cat "$HERE/VERSION" 2>/dev/null || echo unknown)"
[[ $EUID -eq 0 ]] || { echo "run as root: sudo $0" >&2; exit 1; }

# A host installed with 0.8.0 or earlier: its old names (xrcopilotlab) become the new ones first.
[[ ! -x "$HERE/migrate-names.sh" ]] || "$HERE/migrate-names.sh"
OLD_VERSION="$(cat "$APP_DIR/VERSION" 2>/dev/null || true)"
[[ -z "$OLD_VERSION" && -f "$APP_DIR/IntrusionSentinel.Server" ]] && OLD_VERSION="an earlier version"

# --env-file: KEY=value lines, read as data (never run as a script), only the toolkit's own settings. A variable already
# in the environment wins. Errors name the line, never its value (it may be a key or a token).
ENV_KEYS_RE='^(INTRUSION_MCP_(API_KEY|API_KEY_HASH|PROPOSE_KEY|READ_KEY)|PUBLIC_URL|SITE_(TITLE|LOGO)|TRUSTED_SOURCES|MCP_(ALLOW|CERT|CERT_KEY)|CROWDSEC_BOUNCER_COMMUNITY|GUARDIANS_(WITH|WITHOUT)|DASHBOARD_(USER|PASSWORD|ALLOW|PORT)|VPN_[A-Z0-9_]+|SURICATA_INTERFACE|EGRESS_[A-Z0-9_]+|TELEGRAM_(BOT_TOKEN|CHAT_ID)|TEAMS_WORKFLOW_URL|ALERTS_(LANGUAGE|PAGE_URL)|INVESTIGATION_(CROWDSEC_CTI_KEY|ABUSEIPDB_KEY|GREYNOISE_KEY|RDAP|REVERSE_DNS)|ABUSE_REPORT_SIGNATURE|DECOY_(READERS|WEB_PATHS))$'
load_env_file() {
  local file="$1" line key value n=0
  [[ -f "$file" && -r "$file" ]] || { echo "--env-file: $file not found" >&2; exit 2; }
  if [[ -n "$(find "$file" -perm /077 2>/dev/null)" ]]; then echo "--env-file: $file is readable by others: chmod 600 $file" >&2; exit 2; fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1)); line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*(#.*)?$ ]] && continue
    [[ "$line" =~ ^[[:space:]]*(export[[:space:]]+)?([A-Z][A-Z0-9_]*)=(.*)$ ]] || { echo "--env-file: line $n is not KEY=value" >&2; exit 2; }
    key="${BASH_REMATCH[2]}"; value="${BASH_REMATCH[3]}"
    [[ "$key" =~ $ENV_KEYS_RE ]] || { echo "--env-file: line $n: $key is not a setting of the toolkit" >&2; exit 2; }
    if [[ "$value" =~ ^\"(.*)\"$ || "$value" =~ ^\'(.*)\'$ ]]; then value="${BASH_REMATCH[1]}"; fi
    [[ -n "${!key+x}" ]] && continue
    printf -v "$key" '%s' "$value"
    export "${key?}"
  done < "$file"
  echo "settings: $file"
}
[[ -z "$ENV_FILE_IN" ]] || load_env_file "$ENV_FILE_IN"
# The bot's token goes to xrc-alerts only, never in the environment of the other programs this script runs.
TG_TOKEN="${TELEGRAM_BOT_TOKEN:-}"; export -n TELEGRAM_BOT_TOKEN 2>/dev/null || true; unset TELEGRAM_BOT_TOKEN
# The Teams workflow's address is a secret too: the same.
TEAMS_URL="${TEAMS_WORKFLOW_URL:-}"; export -n TEAMS_WORKFLOW_URL 2>/dev/null || true; unset TEAMS_WORKFLOW_URL
# shellcheck source=guardians.sh
. "$HERE/guardians.sh"
# shellcheck source=dashboard.sh
. "$HERE/dashboard.sh"
# shellcheck source=mcp-site.sh
. "$HERE/mcp-site.sh"
# The guardians of this run: the default set, what the settings and the options add, less what a person leaves out now
# or left out before. Checked here, before anything changes; from here on WITH is what this run installs or configures.
# --only is the exact list: the settings add nothing to it (a container's environment may carry them).
if [[ $ONLY_GIVEN -eq 1 ]]; then
  ONLY_WORDS="${ONLY[*]}"
else
  ONLY_WORDS="-"
  if [[ -n "${GUARDIANS_WITH:-}" ]]; then IFS=', ' read -ra more <<< "$GUARDIANS_WITH"; WITH+=("${more[@]}"); fi
  if [[ -n "${GUARDIANS_WITHOUT:-}" ]]; then IFS=', ' read -ra more <<< "$GUARDIANS_WITHOUT"; WITHOUT+=("${more[@]}"); fi
fi
guardians_plan "$ONLY_WORDS" "${WITH[*]}" "${WITHOUT[*]}" || exit 2
WITH=("${GUARDIANS_RUN[@]}")

# The decoys: what they need and their settings, before anything changes.
decoys_check "${WITH[@]}" || exit 2

# A package for the wrong processor would replace a working install with one that cannot start: refuse it first.
PKG_RID="$(cat "$HERE/RID" 2>/dev/null || true)"
case "$(uname -m)" in x86_64) HOST_RID=linux-x64 ;; aarch64|arm64) HOST_RID=linux-arm64 ;; *) HOST_RID="$(uname -m)" ;; esac
[[ -z "$PKG_RID" || "$PKG_RID" == "$HOST_RID" ]] || { echo "this package is for $PKG_RID, this server is $HOST_RID: use the $HOST_RID package" >&2; exit 1; }

# The alerts' settings are checked before anything changes, too (the xrc-alerts of this package).
if [[ -n "$TG_TOKEN$TEAMS_URL${TELEGRAM_CHAT_ID:-}${ALERTS_LANGUAGE:-}${ALERTS_PAGE_URL:-}" ]]; then
  TEAMS_WORKFLOW_URL="$TEAMS_URL" TELEGRAM_BOT_TOKEN="$TG_TOKEN" bash "$HERE/xrc-alerts" from-env --check
fi

# The investigations' settings are checked before anything changes, too.
for v in INVESTIGATION_CROWDSEC_CTI_KEY INVESTIGATION_ABUSEIPDB_KEY INVESTIGATION_GREYNOISE_KEY; do
  [[ -z "${!v:-}" || "${!v}" == none || "${!v}" =~ ^[A-Za-z0-9._-]{8,200}$ ]] || { echo "$v: 8-200 letters, digits, . _ - (or none)" >&2; exit 2; }
done
for v in INVESTIGATION_RDAP INVESTIGATION_REVERSE_DNS; do
  [[ -z "${!v:-}" || "${!v}" =~ ^(on|off)$ ]] || { echo "$v: on or off" >&2; exit 2; }
done

# The abuse reports' signature too.
[[ -z "${ABUSE_REPORT_SIGNATURE:-}" || "$ABUSE_REPORT_SIGNATURE" =~ ^[^[:cntrl:]]{1,200}$ ]] || { echo "ABUSE_REPORT_SIGNATURE: one line, at most 200 characters" >&2; exit 2; }

# The trusted sources are checked before anything changes: a typo must not leave the office on the map as an attacker.
TRUSTED_LINES=()
valid_ipv4() {
  local o='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
  [[ "$1" =~ ^$o\.$o\.$o\.$o$ ]]
}
# Eight groups of 1-4 hex digits, or fewer around a single "::"; the last two may be an IPv4 address (::ffff:1.2.3.4).
valid_ipv6() {
  local a="$1" groups=() n=8 g i
  [[ "$a" == *:* && "$a" != *:::* ]] || return 1
  # A colon alone at either end is not an address (2001:db8::1: or :1::2): nginx would refuse it later.
  [[ "$a" != *[!:]: && "$a" != :[!:]* ]] || return 1
  [[ "${a//::/}" == "${a/::/}" ]] || return 1
  if [[ "$a" == *.* ]]; then valid_ipv4 "${a##*:}" || return 1; a="${a%:*}:0:0"; fi
  [[ "$a" =~ ^[0-9A-Fa-f:]+$ ]] || return 1
  if [[ "$a" == *::* ]]; then
    [[ "$a" == ::* ]] && a="0$a"
    [[ "$a" == *:: ]] && a="${a}0"
    IFS=: read -ra groups <<< "${a/::/:}"
    (( ${#groups[@]} <= 7 )) || return 1
  else
    IFS=: read -ra groups <<< "$a"
    (( ${#groups[@]} == n )) || return 1
  fi
  for i in "${!groups[@]}"; do g="${groups[$i]}"; [[ "$g" =~ ^[0-9A-Fa-f]{1,4}$ ]] || return 1; done
}
# What is wrong with an address or a network, or nothing. The same rules as the service (TrustedNetworks): no network
# wider than a /8 (IPv4) or a /32 (IPv6), and an IPv4 address written as IPv6 (::ffff:203.0.113.10) alone, without a
# prefix.
source_problem() {
  local src="$1" addr prefix="" min max
  addr="${src%/*}"
  if [[ "$src" == */* ]]; then prefix="${src#*/}"; fi
  if valid_ipv4 "$addr"; then min=8; max=32
  elif valid_ipv6 "$addr"; then min=32; max=128
  else echo "'$src' is not an IPv4 or IPv6 address or network (e.g. 203.0.113.10, 192.168.77.0/24, 2001:db8::/48)"; return 0
  fi
  if [[ "$src" == */* ]]; then
    if [[ "$addr" == *:* && ( "$addr" == *.* || "${addr,,}" == ::ffff:* ) ]]; then
      echo "'$src': an IPv4 address written as IPv6 goes without a prefix"; return 0
    fi
    if ! [[ "$prefix" =~ ^[0-9]{1,3}$ ]] || (( 10#$prefix < min || 10#$prefix > max )); then
      echo "'$src': the network prefix must be $min-$max (nothing wider than /$min)"; return 0
    fi
  fi
  return 0
}
if [[ -n "${TRUSTED_SOURCES:-}" && "${TRUSTED_SOURCES,,}" != none ]]; then
  IFS=', ' read -ra trusted_list <<< "$TRUSTED_SOURCES"
  for src in "${trusted_list[@]}"; do
    [[ -n "$src" ]] || continue
    why="$(source_problem "$src")"
    [[ -z "$why" ]] || { echo "TRUSTED_SOURCES: $why" >&2; exit 2; }
    TRUSTED_LINES+=("Site__TrustedSources__${#TRUSTED_LINES[@]}=$src")
  done
fi

# Who may open the monitoring page, and its port: checked here, before anything changes.
[[ $DASHBOARD -eq 0 ]] || dashboard_network_check || exit 2

# The read key of another program: asked and checked here, before anything on the host changes.
RKEY="${INTRUSION_MCP_READ_KEY:-}"; export -n INTRUSION_MCP_READ_KEY 2>/dev/null || true; unset INTRUSION_MCP_READ_KEY
RHASH=""
for id in "$READ_KEY" "$REMOVE_KEY"; do
  [[ -n "$id" ]] || continue
  N="$(low_key_index "$id")"
  [[ -z "$N" ]] || { echo "a key with the id $id is number $N in $ETC_DIR/env and is not a read key: change it by hand" >&2; exit 2; }
done
if [[ -n "$READ_KEY" ]]; then
  if grep -qs '"Keys"' "$APP_DIR/appsettings.Production.json"; then
    echo "--read-key: $APP_DIR/appsettings.Production.json has keys of its own (\"Keys\"): keep the keys in $ETC_DIR/env only, then run again" >&2; exit 2
  fi
  [[ -n "$RKEY" ]] || { read -rsp "Read key for $READ_KEY (reads only): " RKEY; echo; }
  [[ ${#RKEY} -ge 24 ]] || { echo "the read key must be at least 24 characters" >&2; exit 2; }
  RHASH="$(printf '%s' "$RKEY" | sha256sum | cut -d' ' -f1)"
  if hash_in_use "$RHASH" "$(key_index "$READ_KEY")"; then
    echo "this key is already stored for another use: a read key must be a key of its own" >&2; exit 2
  fi
fi
unset RKEY

# Who may reach the published MCP server: checked here too, before anything changes. Never the whole internet: the
# rules of the trusted sources refuse it.
if [[ -n "${MCP_ALLOW:-}" && "${MCP_ALLOW,,}" != none ]]; then
  IFS=', ' read -ra mcp_list <<< "$MCP_ALLOW"
  for src in "${mcp_list[@]}"; do
    [[ -n "$src" ]] || continue
    why="$(source_problem "$src")"
    [[ -z "$why" ]] || { echo "MCP_ALLOW: $why" >&2; exit 2; }
    MCP_RANGES+=("$src")
  done
  [[ ${#MCP_RANGES[@]} -gt 0 ]] || { echo "MCP_ALLOW: give at least one address or network, or none to remove the site" >&2; exit 2; }
  if [[ -n "${MCP_CERT:-}" || -n "${MCP_CERT_KEY:-}" ]]; then
    for v in MCP_CERT MCP_CERT_KEY; do
      [[ -n "${!v:-}" && "${!v}" == /* && "${!v}" =~ ^[A-Za-z0-9._/-]+$ && -f "${!v}" ]] \
        || { echo "$v: the certificate and its key go together, each a file that exists, by its whole path (letters, digits and . _ - /)" >&2; exit 2; }
    done
  fi
fi

if [[ -n "$OLD_VERSION" ]]; then echo "upgrading $OLD_VERSION -> $NEW_VERSION"; else echo "installing $NEW_VERSION"; fi
# Said before the host changes: the guardians this run adds, those this machine cannot hold, those a person left out.
guardians_preview "$DASHBOARD"

# From here on the host changes: the window in which Falco's alerts on accounts, sudoers and units are this install's,
# closed whatever happens (an install stopped half-way still writes its end). On the way out, the links systemctl enable
# made to the units recorded are recorded too.
maintenance_mark start "$NEW_VERSION"
trap 'managed_record_links || true; maintenance_mark end "$NEW_VERSION" || true' EXIT

# The binary is self-contained but uses the system's ICU (dates, country names): a minimal image may not have it.
if ! ldconfig -p | grep -q 'libicuuc\.so'; then
  echo "libicu not found: installing it" >&2
  apt-get update -qq
  ICU_PKG="$(apt-cache pkgnames libicu | grep -E '^libicu[0-9]+$' | sort -V | tail -1)"
  [[ -n "$ICU_PKG" ]] || { echo "no libicu package found: install ICU, then run this script again" >&2; exit 1; }
  apt-get install -y -qq --no-install-recommends "$ICU_PKG"
fi

# nginx first (the page and ModSecurity live in it), then the guardians: the service below then starts with their logs
# (and groups) in place.
[[ $DASHBOARD -eq 1 ]] && dashboard_nginx
# Plainly, never inside a condition: see guardians_run. The choice of a person is written once the guardians are in:
# a run that stops before leaves the choice as it was.
guardians_run
guardians_left_out_write
command -v fail2ban-client >/dev/null || echo "warning: fail2ban is not installed: the server will only see sshd logins" >&2

id -u "$USER_NAME" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$USER_NAME"

# The program: --remove-destination unlinks each file first, so a running service keeps its old copy until the
# restart below instead of failing with "Text file busy".
install -d -m 0755 "$APP_DIR" "$APP_DIR/geo"
cp -r --remove-destination "$HERE/bin/." "$APP_DIR/"
chmod 0755 "$APP_DIR/IntrusionSentinel.Server"
printf '%s\n' "$NEW_VERSION" > "$APP_DIR/VERSION"

# The production settings are the customer's once installed (allowed countries, log paths): never overwritten.
if [[ ! -f "$APP_DIR/appsettings.Production.json" ]]; then
  install -m 0644 "$HERE/appsettings.Production.json" "$APP_DIR/appsettings.Production.json"
elif ! cmp -s "$HERE/appsettings.Production.json" "$APP_DIR/appsettings.Production.json"; then
  install -m 0644 "$HERE/appsettings.Production.json" "$APP_DIR/appsettings.Production.json.new"
  echo "kept your appsettings.Production.json; this version's defaults are in appsettings.Production.json.new"
fi

install -d -m 0750 -g "$USER_NAME" "$ETC_DIR"
# Replaces the lines of $ETC_DIR/env that start with the prefix, keeping every other line (the other key).
set_key_lines() {
  local prefix="$1"; shift
  touch "$ETC_DIR/env"
  ( umask 027 && { grep -v "^$prefix" "$ETC_DIR/env" || true; [[ $# -eq 0 ]] || printf '%s\n' "$@"; } > "$ETC_DIR/env.tmp" )
  chgrp "$USER_NAME" "$ETC_DIR/env.tmp"
  mv -f "$ETC_DIR/env.tmp" "$ETC_DIR/env"
}
if [[ -f "$ETC_DIR/env" && $NEW_KEY -eq 0 ]]; then
  echo "key: kept the one already stored (--new-key to replace it)"
elif [[ $START -eq 1 || $NEW_KEY -eq 1 || -n "${INTRUSION_MCP_API_KEY:-}" ]]; then
  if [[ -n "${INTRUSION_MCP_API_KEY:-}" ]]; then KEY="$INTRUSION_MCP_API_KEY"; else read -rsp "Main key (X-API-Key; an AI that has it can also block attackers): " KEY; echo; fi
  [[ ${#KEY} -ge 24 ]] || { echo "the key must be at least 24 characters" >&2; exit 1; }
  HASH=$(printf '%s' "$KEY" | sha256sum | cut -d' ' -f1)
  set_key_lines 'ApiKeys__Hash=' "ApiKeys__Hash=$HASH"
  unset KEY
  echo "key: stored (its SHA-256 only)"
fi

# The propose key (ApiKeys:Keys:1, role propose): only on request, and only next to the main key.
if [[ $PROPOSE_KEY -eq 1 || -n "${INTRUSION_MCP_PROPOSE_KEY:-}" ]]; then
  grep -q '^ApiKeys__Hash=' "$ETC_DIR/env" 2>/dev/null \
    || { echo "the propose key needs the main key first: run install.sh once without --no-start, or give INTRUSION_MCP_API_KEY" >&2; exit 1; }
  if [[ -n "${INTRUSION_MCP_PROPOSE_KEY:-}" ]]; then PKEY="$INTRUSION_MCP_PROPOSE_KEY"; else read -rsp "Propose key (may propose fixes, never decide): " PKEY; echo; fi
  [[ ${#PKEY} -ge 24 ]] || { echo "the propose key must be at least 24 characters" >&2; exit 1; }
  set_key_lines 'ApiKeys__Keys__1__' 'ApiKeys__Keys__1__Id=propose' \
    "ApiKeys__Keys__1__Hash=$(printf '%s' "$PKEY" | sha256sum | cut -d' ' -f1)" 'ApiKeys__Keys__1__Roles__0=propose'
  unset PKEY
  echo "propose key: stored (its SHA-256 only)"
fi

# The main key always asks for the agents' actions (role act, built in): a separate act key of an earlier version goes.
if [[ -f "$ETC_DIR/env" ]] && grep -q '^ApiKeys__\(Keys__2__\|Roles__\)' "$ETC_DIR/env"; then
  set_key_lines 'ApiKeys__Keys__2__'; set_key_lines 'ApiKeys__Roles__'
  echo "act key: removed (the main key asks for the agents' actions)"
fi

# A read key of another program (ApiKeys:Keys:n from 3, role query): removed and added by its id, the others untouched.
# Every check is made before the first change: a refusal never leaves a key half removed.
if [[ -n "$READ_KEY" ]]; then
  grep -q '^ApiKeys__Hash=' "$ETC_DIR/env" 2>/dev/null \
    || { echo "a read key needs the main key first: run install.sh once without --no-start, or give INTRUSION_MCP_API_KEY" >&2; exit 1; }
  # Again, now that this run's main and propose keys are written.
  if hash_in_use "$RHASH" "$(key_index "$READ_KEY")"; then
    echo "this key is already stored for another use: a read key must be a key of its own" >&2; exit 1
  fi
fi
if [[ -n "$REMOVE_KEY" ]]; then
  N="$(key_index "$REMOVE_KEY")"
  if [[ -n "$N" ]]; then
    set_key_lines "ApiKeys__Keys__${N}__"
    echo "read key $REMOVE_KEY: removed (it stops working when the service restarts)"
  else
    echo "read key $REMOVE_KEY: none stored"
  fi
fi
if [[ -n "$READ_KEY" ]]; then
  N="$(key_index "$READ_KEY")"
  if [[ -n "$N" ]]; then
    # The key is replaced; its other lines (a tenant, written by hand) stay.
    set_key_lines "ApiKeys__Keys__${N}__Hash=" "ApiKeys__Keys__${N}__Hash=$RHASH"
    set_key_lines "ApiKeys__Keys__${N}__Roles__" "ApiKeys__Keys__${N}__Roles__0=query"
  else
    N="$(free_key_index)"
    set_key_lines "ApiKeys__Keys__${N}__" "ApiKeys__Keys__${N}__Id=$READ_KEY" "ApiKeys__Keys__${N}__Hash=$RHASH" "ApiKeys__Keys__${N}__Roles__0=query"
  fi
  echo "read key $READ_KEY: stored (its SHA-256 only; it works when the service restarts)"
fi

# The public address for the AI agent (Connection:PublicUrl), checked before the file is written. The server's place
# on the map is found automatically from its public IP, so there is nothing to set for it.
# Replaces the line of $ETC_DIR/site.env that starts with the prefix, keeping the others.
set_site_line() {
  touch "$ETC_DIR/site.env"
  ( umask 027 && { grep -v "^$1" "$ETC_DIR/site.env" || true; printf '%s\n' "$2"; } > "$ETC_DIR/site.env.tmp" )
  chgrp "$USER_NAME" "$ETC_DIR/site.env.tmp" && mv -f "$ETC_DIR/site.env.tmp" "$ETC_DIR/site.env"
}
if [[ -n "${PUBLIC_URL:-}" ]]; then
  [[ "$PUBLIC_URL" =~ ^https://[^[:space:]]+$ ]] || { echo "PUBLIC_URL must be https://…" >&2; exit 2; }
  set_site_line 'Connection__PublicUrl=' "Connection__PublicUrl=${PUBLIC_URL%/}"
  echo "public URL: ${PUBLIC_URL%/}"
fi
# The page's title and logo for this installation; without them, the product's own.
if [[ -n "${SITE_TITLE:-}" ]]; then
  [[ ${#SITE_TITLE} -le 60 && "$SITE_TITLE" != *$'\n'* ]] || { echo "SITE_TITLE: one line, at most 60 characters" >&2; exit 2; }
  set_site_line 'Site__Title=' "Site__Title=$SITE_TITLE"
  echo "page title: $SITE_TITLE"
fi
if [[ -n "${SITE_LOGO:-}" ]]; then
  [[ -f "$SITE_LOGO" ]] || { echo "SITE_LOGO: $SITE_LOGO not found" >&2; exit 2; }
  ext="${SITE_LOGO##*.}"; ext="${ext,,}"
  [[ "$ext" =~ ^(svg|png|webp|jpg|jpeg)$ ]] || { echo "SITE_LOGO must be svg, png, webp or jpg" >&2; exit 2; }
  rm -f "$ETC_DIR"/logo.*
  install -m 0640 -g "$USER_NAME" "$SITE_LOGO" "$ETC_DIR/logo.$ext"
  set_site_line 'Site__LogoFile=' "Site__LogoFile=$ETC_DIR/logo.$ext"
  echo "page logo: $ETC_DIR/logo.$ext"
fi
# The investigations (checked above). A key's value is never printed.
for pair in CROWDSEC_CTI_KEY:CrowdsecCtiKey ABUSEIPDB_KEY:AbuseIpDbKey GREYNOISE_KEY:GreyNoiseKey; do
  v="INVESTIGATION_${pair%%:*}"; setting="${pair#*:}"
  [[ -n "${!v:-}" ]] || continue
  if [[ "${!v}" == none ]]; then set_site_line "Investigation__$setting=" "Investigation__$setting="; echo "investigation: $setting removed"
  else set_site_line "Investigation__$setting=" "Investigation__$setting=${!v}"; echo "investigation: $setting set"
  fi
done
for pair in RDAP:Rdap REVERSE_DNS:ReverseDns; do
  v="INVESTIGATION_${pair%%:*}"; setting="${pair#*:}"
  [[ -n "${!v:-}" ]] || continue
  set_site_line "Investigation__$setting=" "Investigation__$setting=$([[ ${!v} == on ]] && echo true || echo false)"
  echo "investigation: $setting ${!v}"
done
# The abuse reports' signature (checked above); the level of an earlier version goes: the protection is always the highest.
if [[ -n "${ABUSE_REPORT_SIGNATURE:-}" ]]; then
  if [[ "$ABUSE_REPORT_SIGNATURE" == none ]]; then set_site_line 'Actions__AbuseSignature=' 'Actions__AbuseSignature='
  else set_site_line 'Actions__AbuseSignature=' "Actions__AbuseSignature=$ABUSE_REPORT_SIGNATURE"; fi
  echo "abuse reports: signature set"
fi
if [[ -f "$ETC_DIR/site.env" ]] && grep -q '^Actions__\(Level\|MaxPerHour\|MaxHours\)=' "$ETC_DIR/site.env"; then
  ( umask 027 && grep -v '^Actions__\(Level\|MaxPerHour\|MaxHours\)=' "$ETC_DIR/site.env" > "$ETC_DIR/site.env.tmp" || true )
  chgrp "$USER_NAME" "$ETC_DIR/site.env.tmp" && mv -f "$ETC_DIR/site.env.tmp" "$ETC_DIR/site.env"
  echo "agent actions: the old level setting removed (always the highest protection)"
fi
# The trusted sources (checked above): all the old lines go, the new ones (if any) take their place.
if [[ -n "${TRUSTED_SOURCES:-}" ]]; then
  touch "$ETC_DIR/site.env"
  ( umask 027 && { grep -v '^Site__TrustedSources__' "$ETC_DIR/site.env" || true; [[ ${#TRUSTED_LINES[@]} -eq 0 ]] || printf '%s\n' "${TRUSTED_LINES[@]}"; } \
      > "$ETC_DIR/site.env.tmp" )
  chgrp "$USER_NAME" "$ETC_DIR/site.env.tmp" && mv -f "$ETC_DIR/site.env.tmp" "$ETC_DIR/site.env"
  if [[ ${#TRUSTED_LINES[@]} -eq 0 ]]; then echo "trusted sources: none"; else echo "trusted sources: ${TRUSTED_LINES[*]#*=}"; fi
fi
[[ -f "$ETC_DIR/site.env" ]] && echo "site settings: $ETC_DIR/site.env"
# The decoys, now that site.env has its place (their web paths go there).
[[ " ${GUARDIANS_START[*]} " != *" decoys "* ]] || /usr/local/sbin/xrc-decoys install
# CrowdSec's whitelist follows the trusted sources just written (and the VPN's networks): rewritten on every run where
# CrowdSec is installed, by the program just installed (xrc-crowdsec whitelist), with the service's own checks.
crowdsec_whitelist || true

# The Azure-only mode: the command is always there; the mode is off until a person turns it on.
install -m 0755 "$HERE/xrc-perimeter" /usr/local/sbin/xrc-perimeter
if [[ -f "$ETC_DIR/perimeter.env" ]]; then chgrp "$USER_NAME" "$ETC_DIR/perimeter.env" && chmod 0640 "$ETC_DIR/perimeter.env"; echo "azure-only mode: $ETC_DIR/perimeter.env kept"; fi
# Who signs in to the monitoring page, and how: the command is there before the page's accounts are made.
install -m 0755 "$HERE/xrc-page" /usr/local/sbin/xrc-page
[[ $DASHBOARD -eq 1 ]] && dashboard_setup
# The MCP server published by the package, on request. A refusal is said and never stops the install.
MCP_STATE=""
if [[ "${MCP_ALLOW:-}" =~ ^[Nn][Oo][Nn][Ee]$ ]]; then
  if mcp_site_remove; then MCP_STATE=""; fi
elif [[ ${#MCP_RANGES[@]} -gt 0 ]]; then
  if mcp_site_publish; then
    MCP_STATE=published
    [[ $START -eq 1 ]] || echo "MCP server: nginx serves it at its next reload (sudo systemctl reload nginx)"
  fi
elif mcp_site_ours "$(mcp_site_file)"; then
  echo "MCP server: published on port 443 for $(mcp_site_ranges "$(mcp_site_file)") (kept)"
  # The paths an earlier version gave to each watch of Azure go: this server answers for every watch now.
  if mcp_site_unpublish_watches; then
    MCP_STATE=changed
    [[ $START -eq 1 ]] || echo "MCP server: nginx still serves those paths until its next reload (sudo systemctl reload nginx)"
  fi
fi
if [[ -f "$ETC_DIR/page.env" ]]; then chgrp "$USER_NAME" "$ETC_DIR/page.env" && chmod 0640 "$ETC_DIR/page.env"; echo "page sign-in: $ETC_DIR/page.env kept"; fi

# The alerts on the phone: the command is always there (it is small); they stay off until sudo xrc-alerts telegram.
# alerts.env, if there is one, is the customer's: kept, only its mode and owner put right.
install -m 0755 "$HERE/xrc-alerts" /usr/local/sbin/xrc-alerts
# The local geolocation databases (city and network owner): the command is always there; sudo xrc-geo update fetches them.
install -m 0755 "$HERE/xrc-geo" /usr/local/sbin/xrc-geo
# Is the setup whole: the command is always there; it runs at the end of this script and whenever a person asks.
install -m 0755 "$HERE/xrc-check" /usr/local/sbin/xrc-check
# The agents' actions: the executor is always there (sudo xrc-actions off stops the agents in an emergency).
actions_setup
if [[ -f "$ETC_DIR/alerts.env" ]]; then chgrp "$USER_NAME" "$ETC_DIR/alerts.env" && chmod 0640 "$ETC_DIR/alerts.env"; echo "alerts: $ETC_DIR/alerts.env kept"; fi
# Given in the environment or the --env-file: written there now (checked above); the service starts below with them.
if [[ -n "$TG_TOKEN$TEAMS_URL${TELEGRAM_CHAT_ID:-}${ALERTS_LANGUAGE:-}${ALERTS_PAGE_URL:-}" ]]; then
  TEAMS_WORKFLOW_URL="$TEAMS_URL" TELEGRAM_BOT_TOKEN="$TG_TOKEN" /usr/local/sbin/xrc-alerts from-env
fi
unset TG_TOKEN TEAMS_URL

install -m 0644 "$HERE/$SERVICE.service" "$UNIT"
managed_record "$UNIT"
# The azure mode (experimental, docs/azure/connect.md): a second service, installed switched off. Only a person enables it.
install -m 0644 "$HERE/$SERVICE-azure.service" "/etc/systemd/system/$SERVICE-azure.service"
managed_record "/etc/systemd/system/$SERVICE-azure.service"
# One more workspace is one instance of the template: $SERVICE-azure@<name>, with /etc/intrusion-sentinel/azure.d/<name>.env.
# The folder is out of the host service's sight (its unit says so).
install -d -m 0750 -g "$USER_NAME" "$ETC_DIR/azure.d"
install -m 0644 "$HERE/$SERVICE-azure@.service" "/etc/systemd/system/$SERVICE-azure@.service"
managed_record "/etc/systemd/system/$SERVICE-azure@.service"
# One MCP server for everything: the machine's own server answers for every watch, and may not open the folder of their
# settings. So the watches that are set up are listed for it here, by name only, in the install's own folder (root's):
# it can then name one that never started. azure init keeps the list when a watch is added between two installs.
CLOUD_WATCHES=0
CLOUD_FIRST=0
cloud_watches_list() {
  local f name tmp
  toolkit_state_dir
  # No list yet: the first install of a version with one server for everything.
  [[ -f "$TOOLKIT_STATE_DIR/cloud-watches.tsv" ]] || CLOUD_FIRST=1
  tmp="$(mktemp "$TOOLKIT_STATE_DIR/.cloud-watches.XXXXXX")"
  {
    if [[ -f "$ETC_DIR/azure.env" ]]; then printf 'default\tazure\n'; fi
    for f in "$ETC_DIR"/azure.d/*.env; do
      [[ -f "$f" ]] || continue
      name="${f##*/}"; name="${name%.env}"
      if [[ "$name" =~ ^[a-z0-9]{1,20}$ && "$name" != default ]]; then printf '%s\tazure\n' "$name"; fi
    done
  } > "$tmp" && chmod 0644 "$tmp" && mv -f "$tmp" "$TOOLKIT_STATE_DIR/cloud-watches.tsv"
  CLOUD_WATCHES="$(wc -l < "$TOOLKIT_STATE_DIR/cloud-watches.tsv" | tr -d ' ')"
}
cloud_watches_list
# azure_restart <unit> <url>: only if a person switched it on, it takes the new program too. A failure is said and does not
# stop the installation.
azure_restart() {
  local i
  systemctl is-active --quiet "$1" || return 0
  systemctl restart "$1" || true
  for i in $(seq 1 20); do curl -fsS -o /dev/null "$2/healthz" 2>/dev/null && return 0; sleep 1; done
  echo "WARNING: $1 does not answer, Azure is not being watched: journalctl -u $1 -n 50" >&2
}
if [[ $START -eq 1 ]]; then
  guardians_start_each
  actions_start
  [[ $DASHBOARD -eq 1 ]] && dashboard_start
  if [[ -n "$MCP_STATE" ]]; then mcp_site_start "$MCP_STATE"; fi
  systemctl daemon-reload
  systemctl enable "$SERVICE" >/dev/null 2>&1
  # restart, not start: on a second run the new program and unit must take over.
  systemctl restart "$SERVICE"
  azure_restart "$SERVICE-azure" http://127.0.0.1:8472
  # Each instance answers on the port its own file gives.
  for f in "$ETC_DIR"/azure.d/*.env; do
    [[ -f "$f" ]] || continue
    name="${f##*/}"; name="${name%.env}"
    url="$(sed -n 's|^Urls=\(http://127\.0\.0\.1:[0-9][0-9]*\)$|\1|p' "$f" | tail -n 1)"
    if [[ -n "$url" ]]; then
      azure_restart "$SERVICE-azure@$name" "$url"
    else
      # No port to ask: restarted if it is running, and said, because the unit will refuse this file.
      systemctl try-restart "$SERVICE-azure@$name" || true
      echo "WARNING: $f has no line Urls=http://127.0.0.1:<port>: $SERVICE-azure@$name cannot start, that workspace is not being watched" >&2
    fi
  done
  # The address the service listens on, from the settings in use (a customer may have changed it).
  URL="$(grep -o '"Urls": *"[^"]*"' "$APP_DIR/appsettings.Production.json" | sed 's/.*"\(http[^"]*\)"$/\1/')"
  URL="${URL:-http://127.0.0.1:8470}"
  # With the geolocation databases (DB-IP City and ASN, millions of ranges) the service needs up to a minute or two on
  # a small VPS before it answers: wait up to 3 minutes, saying so, rather than call a slow start a failure.
  for i in $(seq 1 180); do
    if curl -fsS "$URL/healthz" >/dev/null 2>&1; then break; fi
    [[ $i -eq 10 ]] && echo "the service is starting (loading the geolocation databases): waiting up to 3 minutes…"
    sleep 1
  done
  curl -fsS "$URL/healthz" && echo || { echo "the service does not answer: journalctl -u $SERVICE -n 50" >&2; exit 1; }
else
  systemctl enable "$SERVICE"
  [[ $DASHBOARD -eq 1 ]] && systemctl enable nginx >/dev/null 2>&1
  if [[ "$MCP_STATE" == published ]]; then systemctl enable nginx >/dev/null 2>&1 || true; fi
  systemctl enable sentinel-actions.path sentinel-actions.timer >/dev/null 2>&1 || true
  [[ -f "$ETC_DIR/env" ]] || echo "installed, not started: write $ETC_DIR/env (ApiKeys__Hash=<sha256 of the key>) before the first start"
fi

# After a migration from the old names: start what was running, now that the new program is in place.
[[ ! -x "$HERE/migrate-names.sh" ]] || "$HERE/migrate-names.sh" --finish
rm -f "$APP_DIR"/XrCopilotLab.Intrusion.Mcp.Server*

if [[ -n "${DASHBOARD_NEW_PASSWORD:-}" ]]; then
  echo
  echo "Monitoring page: https://<this server>:$DASHBOARD_PORT  (everyone signs in; this is its first administrator)"
  echo "  user: $DASHBOARD_USER  password: $DASHBOARD_NEW_PASSWORD"
  echo "The password is shown only now. To change it: sudo xrc-page password $DASHBOARD_USER"
  echo "For people who see the map only: sudo xrc-page add <name> --viewer"
fi
# One MCP server for everything (specification 015): said in plain words on an upgrade of a machine that watches a
# cloud, because a key now reads more, and an agent connected to a watch's own path stops being answered.
if [[ -n "$OLD_VERSION" ]] && { [[ $CLOUD_FIRST -eq 1 && "$CLOUD_WATCHES" -gt 0 ]] || [[ -n "${MCP_WATCH_PATHS_REMOVED:-}" ]]; }; then
  echo
  echo "CHANGED: one MCP server for everything. The machine's own server (/intrusion-mcp/mcp) now answers for the machine"
  echo "  and for the $CLOUD_WATCHES watch(es) of a cloud on it: intrusion_coverage says what it watches, intrusion_cloud_alerts reads them."
  echo "  Every key that reads the machine now reads every watch too: the main key, the propose key and every read key."
  echo "  A program you gave a read key to sees every workspace this machine watches: take the key away if it should not"
  echo "  (sudo ./install.sh --remove-key <id>)."
  if [[ -n "${MCP_WATCH_PATHS_REMOVED:-}" ]]; then
    echo "  The $MCP_WATCH_PATHS_REMOVED path(s) of the watches (/azure-mcp/..., each with its own key) are gone from the site: an AI agent"
    echo "  connected to one of them must be connected to /intrusion-mcp/mcp instead, with the machine's key."
  fi
  echo "  If you added blocks for /azure-mcp/... to a site of your own, remove them by hand: the install does not touch your site."
fi
# The upgrade from a version where the map was open to anyone who reached the page: said in plain words when it
# happens, because a screen on a wall or a link kept by someone now shows the sign-in.
if [[ -n "${DASHBOARD_CLOSED:-}" ]]; then
  echo
  echo "CHANGED: the map of the monitoring page is no longer open. Everyone signs in, and nothing is shown before."
  if [[ -n "${DASHBOARD_ADOPTED:-}" ]]; then
    echo "  The account the page had, $DASHBOARD_ADOPTED, is an administrator with the same password."
    echo "  That password is kept in the old form: set it again when you can with sudo xrc-page password $DASHBOARD_ADOPTED"
  fi
  echo "  For people who must see the map only:  sudo xrc-page add <name> --viewer"
  echo "  On a machine in Azure, to sign in with Microsoft Entra ID:  sudo xrc-page entra"
fi
# Is the setup whole? Said at the end of every run that starts the services: an install must never look finished when a
# part of it is off. It does not fail the install: what it finds is for a person to fix.
if [[ $START -eq 1 ]]; then echo; /usr/local/sbin/xrc-check --quiet || true; fi
# The guardians again, where a person reads last. One that failed changes the result: 3, the server is installed and a
# guardian is not.
guardians_said() {
  echo
  printf '%s' "$GUARDIANS_REPORT"
  [[ $GUARDIANS_FAILED -eq 0 ]] || echo "A guardian was not installed: the server works without it. Run the install again once the cause is fixed." >&2
}
# The last line of a run that ends with 3, word for word: a program that reads the result asks for the line too, because
# other commands also end with 3.
ended_with_3() { echo "install: ended with code 3, the server is installed and a guardian is not"; exit 3; }
if [[ -n "$OLD_VERSION" ]]; then
  guardians_said
  echo "upgraded to $NEW_VERSION"
  [[ $GUARDIANS_FAILED -eq 0 ]] || ended_with_3
  exit 0
fi
if mcp_site_ours "$(mcp_site_file)"; then
  cat <<'EOF'

Installed. The server listens on 127.0.0.1:8470 only (not 8080: CrowdSec's local API is there). The MCP server and the
API are published on port 443 under /intrusion-mcp/ (mcp, api/, a2a), for the addresses in MCP_ALLOW; every call still
needs its key. This one server answers for the machine and for every watch of a cloud set up on it: ask it what it
watches (intrusion_coverage). A key that reads the machine reads the watches too.
EOF
else
  cat <<'EOF'

Installed. The server listens on 127.0.0.1:8470 only (not 8080: CrowdSec's local API is there): publish it through the nginx already on the host, with TLS,
and allow only the AI agent's outbound addresses (and, for Claude Desktop through mcp-remote, your computer's), for example:
EOF
  mcp_block
  cat <<'EOF'

On a machine with no site of its own the install publishes it for you:  sudo MCP_ALLOW="<addresses>" ./install.sh
EOF
fi
cat <<'EOF'

Geolocation (optional): sudo xrc-geo update downloads DB-IP's "IP to City Lite" and "IP to ASN Lite" (who owns each
network) into /opt/intrusion-sentinel/geo/ (dbip-city-lite.csv.gz, dbip-asn-lite.csv.gz); run it monthly
(https://db-ip.com/db/lite.php, CC BY 4.0) and run: systemctl restart intrusion-sentinel
EOF
guardians_said
[[ $GUARDIANS_FAILED -eq 0 ]] || ended_with_3
