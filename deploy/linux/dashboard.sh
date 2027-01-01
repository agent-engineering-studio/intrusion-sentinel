# The monitoring page, published by nginx on its own port (8471), over HTTPS, to the internal network only. Nobody sees
# anything of it before signing in: who signs in sees the map, an administrator also the other tabs (the SOC advice, the
# host status). The server decides who reads what; this site only carries the requests to it.
# Sourced by install.sh, as root. Idempotent: the certificate and the page's key are made once and kept; the nginx site
# is rewritten on every run, from the addresses and the port in PAGE_NETWORK, which a run keeps.
#   DASHBOARD_PORT      the port (default 8471): not 80 or 443, so the customer's sites are not touched
#   DASHBOARD_ALLOW     who may open it (default: loopback and the private ranges); space-separated addresses or networks.
#                       Given, it replaces the whole list; not given, the list in PAGE_NETWORK is kept; default: the
#                       first list again
#   DASHBOARD_USER      the first administrator of the page (default admin)
#   DASHBOARD_PASSWORD  its password, at least 10 characters. Given (the environment, or the container's .env): it is the
#                       one in use, set again on every run, so changing it there changes it. Not given: generated on the
#                       first install and printed once.
# More accounts, viewers, and the sign-in with Microsoft Entra ID: sudo xrc-page.
# The page reads the package's API through this site, which adds a key of its own (Id "dashboard"): the browser never
# sees a key, and the key the AI agent uses is not shared with the page. For the server that key means "a person at a
# browser": a request with it is answered only to who signed in.

DASHBOARD_SITE=sentinel-dashboard
# Who may open the page, and its port: a file a person can read and change, and no update forgets. Read as data, never
# run as a script. Older versions kept the list only in the nginx site: the first run copies it from there.
PAGE_NETWORK=/etc/intrusion-sentinel/page-network.env

dashboard_site_file() {
  if [[ -d /etc/nginx/sites-available ]]; then echo "/etc/nginx/sites-available/$DASHBOARD_SITE"; else echo "/etc/nginx/conf.d/$DASHBOARD_SITE.conf"; fi
}
# The site nginx has now: a file of its own in sites-enabled, where an editor replaced the link, is the one in use.
dashboard_site_now() {
  local on=/etc/nginx/sites-enabled/$DASHBOARD_SITE
  if [[ -f "$on" && ! -L "$on" ]]; then echo "$on"; else dashboard_site_file; fi
}
# What holds for the whole page: the lines before the first location, up to "deny all": what follows it lets nobody in.
# An address let in to one path only stays out.
dashboard_site_head() { sed -e '/^[[:space:]]*location[[:space:]]/,$d' -e '/^[[:space:]]*deny[[:space:]][[:space:]]*all[[:space:]]*;/q' "$(dashboard_site_now)" 2>/dev/null || true; }
# The addresses of the site, also of one changed by hand (other spaces, a comment after the address).
dashboard_site_allow() {
  dashboard_site_head | sed -nE 's/^[[:space:]]*allow[[:space:]]+(all|[0-9A-Fa-f.:]+(\/[0-9]{1,3})?)[[:space:]]*;[[:space:]]*(#.*)?$/\1/p' | tr '\n' ' ' | sed 's/ $//' || true
}
dashboard_site_port() { dashboard_site_head | sed -nE 's/^[[:space:]]*listen[[:space:]]+([0-9]{1,5})[[:space:]]+ssl.*;.*$/\1/p' | head -n 1 || true; }
dashboard_network_read() { sed -nE "s/^[[:space:]]*(export[[:space:]]+)?$1=[\"']?([^\"'#]*)[\"']?[[:space:]]*(#.*)?\$/\\2/p" "$PAGE_NETWORK" 2>/dev/null | tail -n 1 | tr -d '\r' | sed 's/[[:space:]]*$//' || true; }
# One list, one space between its words: commas, tabs and new lines are separators too.
dashboard_words() { printf '%s' "$1" | tr ',\n\t\r' '    ' | tr -s ' ' | sed 's/^ //; s/ $//'; }

# The number of the first line of the file that is not a comment nor one of its two settings, whole on one line. It
# takes only what dashboard_network_read reads: no quote and no # inside the value, and each setting once (of two lines
# one would be ignored, and it may be the one a person just wrote).
dashboard_network_bad_line() {
  local line n=0 re seen=""
  re='^[[:space:]]*(export[[:space:]]+)?DASHBOARD_(ALLOW|PORT)=("[^"'"'"'#]*"|'"'[^\"'#]*'"'|[^"'"'"'#]*)[[:space:]]*(#.*)?$'
  [[ -f "$PAGE_NETWORK" ]] || return 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1)); line="${line%$'\r'}"
    if [[ "$line" =~ ^[[:space:]]*(#.*)?$ ]]; then continue; fi
    [[ "$line" =~ $re ]] || { echo "$n"; return 0; }
    [[ "$seen" != *"${BASH_REMATCH[2]}"* ]] || { echo "$n"; return 0; }
    seen="$seen ${BASH_REMATCH[2]}"
  done < "$PAGE_NETWORK"
}

# dashboard_network_save <addresses> <port>: written whole or not at all, so a full disk never leaves half a list.
dashboard_network_save() {
  local new
  new="$(mktemp "$PAGE_NETWORK.XXXXXX")" || return 1
  if printf '%s\n' "# Who may open the monitoring page (addresses or networks, separated by spaces), and its port." \
      "# Kept by every update. To change it: edit this file, then run sudo ./install.sh from the package's folder." \
      "DASHBOARD_ALLOW=\"$1\"" "DASHBOARD_PORT=$2" > "$new" && chmod 0640 "$new" && mv -f "$new" "$PAGE_NETWORK"; then return 0; fi
  rm -f "$new"; return 1
}

# From here: what was given, or the file, or the site of an older version, or the default.
DASHBOARD_OLD_ALLOW="$(dashboard_site_allow)"
DASHBOARD_OLD_PORT="$(dashboard_site_port)"
DASHBOARD_SAVED_ALLOW="$(dashboard_words "$(dashboard_network_read DASHBOARD_ALLOW)")"
DASHBOARD_ALLOW="$(dashboard_words "${DASHBOARD_ALLOW:-}")"
DASHBOARD_FROM=given
if [[ "$DASHBOARD_ALLOW" == default ]]; then
  DASHBOARD_ALLOW=""
elif [[ -z "$DASHBOARD_ALLOW" ]]; then
  if [[ -n "$DASHBOARD_SAVED_ALLOW" ]]; then DASHBOARD_ALLOW="$DASHBOARD_SAVED_ALLOW"; DASHBOARD_FROM=file
  else DASHBOARD_ALLOW="$DASHBOARD_OLD_ALLOW"; DASHBOARD_FROM=site; fi
fi
DASHBOARD_SAVED_PORT="$(dashboard_network_read DASHBOARD_PORT)"
DASHBOARD_PORT="${DASHBOARD_PORT:-$DASHBOARD_SAVED_PORT}"
DASHBOARD_PORT="${DASHBOARD_PORT:-$DASHBOARD_OLD_PORT}"
DASHBOARD_PORT="${DASHBOARD_PORT:-8471}"
DASHBOARD_FIRST_ALLOW="127.0.0.1 ::1 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7"
DASHBOARD_ALLOW="${DASHBOARD_ALLOW:-$DASHBOARD_FIRST_ALLOW}"
DASHBOARD_USER="${DASHBOARD_USER:-admin}"
DASHBOARD_DIR=/etc/nginx/sentinel-dashboard
DASHBOARD_ENV=/etc/intrusion-sentinel/dashboard.env
DASHBOARD_LOG=/var/log/nginx/sentinel-dashboard.log
DASHBOARD_OLD_LINES="$(dashboard_site_head | grep -cE '^[[:space:]]*allow[[:space:]]' || true)"
DASHBOARD_OLD_DENY="$(dashboard_site_head | grep -E '^[[:space:]]*deny[[:space:]]' | grep -cvE '^[[:space:]]*deny[[:space:]]+all[[:space:]]*;' || true)"
PAGE_USERS=/etc/intrusion-sentinel/page-users
NGINX_MARKER=/etc/nginx/.sentinel-installed

# An address or a network that nginx takes, or the word all. valid_ipv4 and valid_ipv6 are in install.sh.
dashboard_network_valid() {
  local addr="${1%%/*}" max
  [[ "$1" != all ]] || return 0
  if valid_ipv4 "$addr"; then max=32; elif valid_ipv6 "$addr"; then max=128; else return 1; fi
  [[ "$1" != */* ]] || { [[ "${1#*/}" =~ ^(0|[1-9][0-9]{0,2})$ ]] && (( ${1#*/} <= max )); }
}

# Before anything changes: a word that is not an address would make nginx refuse the whole site, and a line of the file
# that cannot be read would bring back who was taken out of it.
dashboard_network_check() {
  local a where="DASHBOARD_ALLOW" list bad docker="In a container: give DASHBOARD_ALLOW in server.env, which writes the file again, and start it."
  bad="$(dashboard_network_bad_line)"
  if [[ -n "$bad" && "$DASHBOARD_FROM" != given ]]; then
    echo "$PAGE_NETWORK: line $bad cannot be read. Write each setting once, on one line, with no spaces around the = and no quotes or # inside the list: DASHBOARD_ALLOW=\"address address\". $docker" >&2; return 1
  elif [[ -n "$bad" ]]; then
    echo "WARNING: $PAGE_NETWORK: line $bad cannot be read; the file is written again with the DASHBOARD_ALLOW given and the port $DASHBOARD_PORT" >&2
  fi
  case "$DASHBOARD_FROM" in file) where="$PAGE_NETWORK" ;; site) where="$(dashboard_site_now) (the page's nginx site)" ;; esac
  read -ra list <<< "$DASHBOARD_ALLOW"
  for a in "${list[@]}"; do
    dashboard_network_valid "$a" || { echo "$where: '${a//[^[:print:]]/?}' is not an address or a network" >&2; [[ "$DASHBOARD_FROM" != file ]] || echo "$docker" >&2; return 1; }
  done
  if [[ ! "$DASHBOARD_PORT" =~ ^[1-9][0-9]{0,4}$ ]] || (( DASHBOARD_PORT > 65535 )); then
    echo "DASHBOARD_PORT (given, or in $PAGE_NETWORK): '${DASHBOARD_PORT//[^[:print:]]/?}' is not a number from 1 to 65535. In a container: give DASHBOARD_PORT in server.env, and start it" >&2; return 1
  fi
}

# What a person should know of the list this run used.
dashboard_network_say() {
  local a list old lost=0 left="" least
  read -ra list <<< "$DASHBOARD_ALLOW"
  if [[ "$(dashboard_words "$(dashboard_network_read DASHBOARD_ALLOW)")" == "$DASHBOARD_ALLOW" ]]; then
    echo "dashboard: who may open it: ${list[*]} (kept in $PAGE_NETWORK)"
  else
    echo "dashboard: who may open it: ${list[*]} (only until the next update)"
  fi
  for a in "${list[@]}"; do
    least=8; if [[ "$a" == *:* ]]; then least=7; fi
    if [[ "$a" == all ]] || { [[ "$a" == */* ]] && (( ${a#*/} < least )); }; then
      echo "WARNING: the monitoring page answers every address, or nearly ($a): strangers can reach its sign-in" >&2; break
    fi
  done
  [[ "$DASHBOARD_FROM" != given ]] || return 0
  # An address written by hand in the nginx site, and not in the file, is taken out by this run: said, never silent.
  read -ra old <<< "$DASHBOARD_OLD_ALLOW"
  for a in ${old[@]+"${old[@]}"}; do [[ " ${list[*]} " == *" $a "* ]] || left="$left $a"; done
  # The first list, as the container's image has it, was nobody's choice: nothing to say.
  if [[ -n "$left" && "$DASHBOARD_OLD_ALLOW" != "$DASHBOARD_FIRST_ALLOW" ]]; then echo "WARNING: taken out of the page's nginx site, because $PAGE_NETWORK does not have them:$left" >&2; fi
  lost=$((DASHBOARD_OLD_LINES - ${#old[@]}))
  if [[ $lost -gt 0 ]]; then echo "WARNING: $lost 'allow' line(s) of the page's old nginx site could not be read and are not kept: check $PAGE_NETWORK" >&2; fi
  if [[ "$DASHBOARD_OLD_DENY" -gt 0 ]]; then echo "WARNING: $DASHBOARD_OLD_DENY 'deny' line(s) written by hand in the page's nginx site are not kept: only the addresses let in are" >&2; fi
}

dashboard_nginx() {
  if command -v nginx >/dev/null; then return 0; fi
  echo "installing nginx (it serves only the toolkit's own sites)"
  # Not started by the package: its default site takes port 80, which may belong to another web server.
  printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d && chmod +x /usr/sbin/policy-rc.d
  apt_install nginx || { rm -f /usr/sbin/policy-rc.d; return 1; }
  rm -f /usr/sbin/policy-rc.d /etc/nginx/sites-enabled/default
  touch "$NGINX_MARKER"
}

# Whether this nginx has the ModSecurity module: loaded from modules-enabled (the Debian and Ubuntu package) or built in.
nginx_has_modsecurity() {
  compgen -G '/etc/nginx/modules-enabled/*modsecurity*' >/dev/null && return 0
  nginx -V 2>&1 | grep -qi 'modsecurity'
}

# The program just installed keeps the accounts (… page …): it hashes the passwords and writes the file whole.
page_accounts() { "${APP_DIR:-/opt/intrusion-sentinel}/IntrusionSentinel.Server" page "$@" --file "$PAGE_USERS"; }

# The page's accounts. A password given in the environment is the first administrator's, set again on every run. With
# no account yet: the one an older version kept for nginx becomes an administrator with the same password (the upgrade);
# on a new install one is made, with a password printed once.
dashboard_accounts() {
  if [[ ! "$DASHBOARD_USER" =~ ^[A-Za-z0-9._@-]+$ ]]; then
    echo "dashboard: DASHBOARD_USER may hold only letters, digits and . _ @ -" >&2; return 1
  fi
  local names; names="$(page_accounts list 2>/dev/null | awk -F'\t' 'NF > 1 { print $1 }')"
  if [[ -n "${DASHBOARD_PASSWORD:-}" ]]; then
    local how=(add "$DASHBOARD_USER" --admin)
    if grep -qixF -- "$DASHBOARD_USER" <<< "$names"; then how=(password "$DASHBOARD_USER"); fi
    if printf '%s\n' "$DASHBOARD_PASSWORD" | page_accounts "${how[@]}" >/dev/null 2>&1; then
      names="$DASHBOARD_USER"
    else
      echo "dashboard: DASHBOARD_PASSWORD was not accepted (at least 10 characters, on one line): the accounts are left as they were" >&2
    fi
  fi
  if [[ -z "$names" ]]; then
    if [[ -f "$DASHBOARD_DIR/htpasswd" ]] && page_accounts adopt --htpasswd "$DASHBOARD_DIR/htpasswd" >/dev/null 2>&1; then
      DASHBOARD_ADOPTED="$(page_accounts list | awk -F'\t' 'NR == 1 { print $1 }')"
    else
      local made
      made="$(page_accounts add "$DASHBOARD_USER" --admin --generate)" || { echo "dashboard: the page's first account could not be made" >&2; return 1; }
      DASHBOARD_NEW_PASSWORD="$(sed -n 's/^password: //p' <<< "$made")"
    fi
  fi
  # nginx no longer asks for a password: the file it read is not kept.
  rm -f "$DASHBOARD_DIR/htpasswd"
  [[ -f "$PAGE_USERS" ]] && chgrp "$USER_NAME" "$PAGE_USERS" && chmod 0640 "$PAGE_USERS"
}

# Wrong passwords at the page's sign-in, in fail2ban: the server slows them down by itself, and here the address that
# goes on is banned, in the log the toolkit already reads. Only where fail2ban is installed. Its configuration is tested
# before the reload: a jail that fail2ban refuses is removed, and fail2ban is left as it was.
dashboard_jail() {
  command -v fail2ban-client >/dev/null && [[ -d /etc/fail2ban/jail.d ]] || return 0
  # fail2ban does not start a jail whose log is missing.
  [[ -f "$DASHBOARD_LOG" ]] || { install -d /var/log/nginx; install -m 0640 -o www-data -g adm /dev/null "$DASHBOARD_LOG" 2>/dev/null || : > "$DASHBOARD_LOG"; }
  cat > /etc/fail2ban/filter.d/sentinel-page.conf <<'FILTER'
# Written by intrusion-sentinel: a sign-in to the monitoring page that was refused (wrong name or password, or too many).
# On this site only the sign-in takes a POST, so any refused POST is one, however its address is spelled. The address at
# the start of the line is the one nginx saw: nothing a client writes later in the line can put another one there.
[Definition]
failregex = ^<HOST> \S+ .* \[[^\]]+\] "POST \S+ HTTP/[0-9.]+" (?:401|429)\s
ignoreregex =
FILTER
  cat > /etc/fail2ban/jail.d/sentinel-page.conf <<JAIL
# Written by intrusion-sentinel: bans an address that keeps trying passwords at the monitoring page.
[sentinel-page]
enabled = true
filter = sentinel-page
port = $DASHBOARD_PORT
logpath = $DASHBOARD_LOG
backend = auto
maxretry = 10
findtime = 600
bantime = 3600
JAIL
  if ! fail2ban-client -t >/dev/null 2>&1; then
    rm -f /etc/fail2ban/filter.d/sentinel-page.conf /etc/fail2ban/jail.d/sentinel-page.conf
    echo "dashboard: fail2ban refuses the page's jail: removed it, fail2ban unchanged. The server still slows wrong passwords down." >&2
    return 0
  fi
  if systemctl is-active --quiet fail2ban; then fail2ban-client reload >/dev/null 2>&1 || true; fi
}

dashboard_setup() {
  dashboard_nginx || return 1
  install -d -m 0750 "$DASHBOARD_DIR"

  # A self-signed certificate for the host's names and addresses: the browser warns once, the password travels encrypted.
  if [[ ! -f "$DASHBOARD_DIR/tls.crt" ]]; then
    local san="DNS:$(hostname),DNS:localhost" ip
    for ip in $(hostname -I 2>/dev/null) 127.0.0.1; do san="$san,IP:$ip"; done
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 825 -subj "/CN=$(hostname)" \
      -addext "subjectAltName=$san" -keyout "$DASHBOARD_DIR/tls.key" -out "$DASHBOARD_DIR/tls.crt" >/dev/null 2>&1
    chmod 0600 "$DASHBOARD_DIR/tls.key"
  fi

  dashboard_accounts || return 1
  chgrp www-data "$DASHBOARD_DIR" 2>/dev/null
  chmod 0750 "$DASHBOARD_DIR"

  # The page's key: in clear for nginx only (root), its hash for the service.
  if [[ ! -f "$DASHBOARD_DIR/key.conf" || ! -f "$DASHBOARD_ENV" ]]; then
    local key; key="$(openssl rand -hex 24)"
    ( umask 077 && printf 'proxy_set_header X-API-Key "%s";\n' "$key" > "$DASHBOARD_DIR/key.conf" )
    ( umask 027 && printf 'ApiKeys__Keys__0__Id=dashboard\nApiKeys__Keys__0__Hash=%s\n' "$(printf '%s' "$key" | sha256sum | cut -d' ' -f1)" > "$DASHBOARD_ENV" )
    chgrp "$USER_NAME" "$DASHBOARD_ENV"
  fi

  # The list an older version kept only in the site goes to the file before the site is touched.
  # Not over a file with a line that cannot be read: if nginx then refuses, the next run must stop on that line.
  if [[ -z "$DASHBOARD_SAVED_ALLOW" && -n "$DASHBOARD_OLD_ALLOW" && -z "$(dashboard_network_bad_line)" ]]; then
    dashboard_network_save "$DASHBOARD_OLD_ALLOW" "${DASHBOARD_SAVED_PORT:-${DASHBOARD_OLD_PORT:-8471}}" || { echo "dashboard: $PAGE_NETWORK could not be written: the page is left as it was" >&2; return 1; }
  fi
  local allow="" a list
  read -ra list <<< "$DASHBOARD_ALLOW"
  for a in "${list[@]}"; do allow="$allow    allow $a;"$'\n'; done
  # "modsecurity off" is a directive of the ModSecurity module: without the module nginx does not know it and refuses the
  # whole configuration. Written only when the module is there (installed by --with modsecurity, before this runs).
  local waf=""
  if nginx_has_modsecurity; then waf="    modsecurity off;"; fi
  local site
  site="$(dashboard_site_file)"
  # An older version's site left the map open to anyone: said once, at the upgrade that closes it.
  if [[ -f "$site" ]] && grep -q 'auth_basic' "$site"; then DASHBOARD_CLOSED=1; fi
  cat > "$site" <<SITE
# Written by intrusion-sentinel (install.sh): the monitoring page, read-only, internal network only. Nothing of it is
# seen before signing in: the server answers each request by who the person is (nobody, a viewer, an administrator).
server {
    listen $DASHBOARD_PORT ssl;
    listen [::]:$DASHBOARD_PORT ssl;
    server_name _;
    ssl_certificate     $DASHBOARD_DIR/tls.crt;
    ssl_certificate_key $DASHBOARD_DIR/tls.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    # The page's own log: its requests every few seconds are not the sites' traffic the package reads. fail2ban reads
    # in it the sign-ins that were refused (the jail sentinel-page).
    access_log $DASHBOARD_LOG;

$allow    deny all;

    # The WAF watches the customer's sites, not the package's own page and API: otherwise its polling and the AI agent's
    # calls would be inspected by the CRS and fill the audit log the package itself reads. Empty without the WAF.
$waf

    add_header X-Frame-Options DENY always;
    add_header X-Content-Type-Options nosniff always;
    add_header Content-Security-Policy "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'" always;

    # The page itself: static files, with no data in them.
    location = / { proxy_pass http://127.0.0.1:8470; }
    location = /index.html { proxy_pass http://127.0.0.1:8470; }
    location = /sentinel-logo.svg { proxy_pass http://127.0.0.1:8470; }
    location /vendor/ { proxy_pass http://127.0.0.1:8470; }
    # The sign-in and the sign-out. With the page's key: the server lets a person sign in only through this site.
    location /auth/ {
        limit_except GET POST { deny all; }
        client_max_body_size 64k;
        include $DASHBOARD_DIR/key.conf;
        # The browser's address, for the server's count of wrong passwords and its log. Set here, in each place that
        # passes a request on (nginx does not inherit it where another header is set), so what a browser sends under
        # that name is never believed.
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_pass http://127.0.0.1:8470;
    }
    # What the page reads, and this installation's name and logo. GET only, and never /mcp. With the page's key the
    # server asks for a session: without one it answers 401, to a viewer only the map's routes, in the public view.
    location ~ ^/(api/|brand\$|logo\$) {
        limit_except GET { deny all; }
        include $DASHBOARD_DIR/key.conf;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_pass http://127.0.0.1:8470;
    }
    location / { return 404; }
}
SITE
  [[ -d /etc/nginx/sites-enabled ]] && ln -sf "$site" /etc/nginx/sites-enabled/$DASHBOARD_SITE
  # The reason is read before the site is removed: after, nginx -t passes and would say that all is well.
  local why
  if ! why="$(nginx -t 2>&1)"; then
    rm -f "$site" /etc/nginx/sites-enabled/$DASHBOARD_SITE
    echo "dashboard: nginx -t fails with the page's site: removed it, nginx unchanged. nginx said:" >&2
    printf '%s\n' "$why" | tail -3 >&2
    if [[ "$DASHBOARD_FROM" == given ]]; then echo "dashboard: the list just given is NOT kept: give it again once nginx accepts its configuration" >&2; fi
    if [[ -f "$PAGE_NETWORK" ]]; then echo "dashboard: who may open the page is still in $PAGE_NETWORK: if nginx names an address or the port above, correct it where it was given or there, then run install.sh again" >&2; fi
    return 1
  fi
  # Only now: a list nginx refused is never the one kept. A file that already says the same is left as a person wrote it.
  if [[ -n "$(dashboard_network_bad_line)" || "$(dashboard_words "$(dashboard_network_read DASHBOARD_ALLOW)")" != "$DASHBOARD_ALLOW" || "$(dashboard_network_read DASHBOARD_PORT)" != "$DASHBOARD_PORT" ]]; then
    dashboard_network_save "$DASHBOARD_ALLOW" "$DASHBOARD_PORT" || echo "WARNING: $PAGE_NETWORK could not be written: the next update may not keep who may open the page" >&2
  fi
  dashboard_jail
  echo "dashboard: https://$(hostname -I 2>/dev/null | awk '{print $1}'):$DASHBOARD_PORT (everyone signs in; accounts: sudo xrc-page list)"
  dashboard_network_say
}

dashboard_start() {
  systemctl enable nginx >/dev/null 2>&1 || true
  if systemctl is-active --quiet nginx; then systemctl reload nginx; else systemctl start nginx; fi
}
