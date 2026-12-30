# The monitoring page, published by nginx on its own port (8471), over HTTPS, to the internal network only. Nobody sees
# anything of it before signing in: who signs in sees the map, an administrator also the other tabs (the SOC advice, the
# host status). The server decides who reads what; this site only carries the requests to it.
# Sourced by install.sh, as root. Idempotent: the certificate and the page's key are made once and kept; the nginx site
# is rewritten on every run.
#   DASHBOARD_PORT      the port (default 8471): not 80 or 443, so the customer's sites are not touched
#   DASHBOARD_ALLOW     who may open it (default: loopback and the private ranges); space-separated addresses or networks
#   DASHBOARD_USER      the first administrator of the page (default admin)
#   DASHBOARD_PASSWORD  its password, at least 10 characters. Given (the environment, or the container's .env): it is the
#                       one in use, set again on every run, so changing it there changes it. Not given: generated on the
#                       first install and printed once.
# More accounts, viewers, and the sign-in with Microsoft Entra ID: sudo xrc-page.
# The page reads the package's API through this site, which adds a key of its own (Id "dashboard"): the browser never
# sees a key, and the key the AI agent uses is not shared with the page. For the server that key means "a person at a
# browser": a request with it is answered only to who signed in.

DASHBOARD_PORT="${DASHBOARD_PORT:-8471}"
DASHBOARD_ALLOW="${DASHBOARD_ALLOW:-127.0.0.1 ::1 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7}"
DASHBOARD_USER="${DASHBOARD_USER:-admin}"
DASHBOARD_DIR=/etc/nginx/sentinel-dashboard
DASHBOARD_ENV=/etc/intrusion-sentinel/dashboard.env
DASHBOARD_SITE=sentinel-dashboard
DASHBOARD_LOG=/var/log/nginx/sentinel-dashboard.log
PAGE_USERS=/etc/intrusion-sentinel/page-users
NGINX_MARKER=/etc/nginx/.sentinel-installed

dashboard_nginx() {
  if command -v nginx >/dev/null; then return 0; fi
  echo "dashboard: installing nginx (it serves the page on port $DASHBOARD_PORT only)"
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

  local allow="" a
  for a in $DASHBOARD_ALLOW; do allow="$allow    allow $a;"$'\n'; done
  # "modsecurity off" is a directive of the ModSecurity module: without the module nginx does not know it and refuses the
  # whole configuration. Written only when the module is there (installed by --with modsecurity, before this runs).
  local waf=""
  if nginx_has_modsecurity; then waf="    modsecurity off;"; fi
  local site=/etc/nginx/sites-available/$DASHBOARD_SITE
  [[ -d /etc/nginx/sites-available ]] || site=/etc/nginx/conf.d/$DASHBOARD_SITE.conf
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
    return 1
  fi
  dashboard_jail
  echo "dashboard: https://$(hostname -I 2>/dev/null | awk '{print $1}'):$DASHBOARD_PORT (everyone signs in; accounts: sudo xrc-page list)"
}

dashboard_start() {
  systemctl enable nginx >/dev/null 2>&1 || true
  if systemctl is-active --quiet nginx; then systemctl reload nginx; else systemctl start nginx; fi
}
