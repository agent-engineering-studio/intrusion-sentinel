#!/usr/bin/env bash
# The MCP server and the API, published by the package itself (sourced by install.sh): one more site of the nginx the
# page uses, on port 443, that serves only what an AI agent calls under /intrusion-mcp/ (the MCP server, the API, the
# agent-to-agent endpoint and its card) and only to the addresses a person names. Not the monitoring page.
#   MCP_ALLOW      who may call: IPv4 or IPv6 addresses or networks, separated by spaces or commas (checked by install.sh
#                  with the rules of TRUSTED_SOURCES: never the whole internet). none removes the site. Not given: the
#                  site is left as it is, published or not
#   MCP_CERT       a certificate a person holds, and
#   MCP_CERT_KEY   its key: both or neither. Without them the machine's own self-signed certificate
# Two locks: nginx lets in the ranges, and the server still asks every call for its key (X-API-Key). The site carries no
# key. One server for everything: on a machine that watches a cloud, the machine's own server answers for every watch
# (intrusion_cloud_alerts), and no watch has a path of its own here. The paths an earlier version wrote for the watches
# of Azure are taken away (mcp_site_unpublish_watches).
# It never touches a site it did not write: if another site, or another program, listens on port 443, nothing is
# published and the block to add to that site is printed.

MCP_SITE=intrusion-sentinel-mcp
MCP_MARK='# Written by Intrusion Sentinel (mcp-site.sh). Changed by hand, it is overwritten.'
MCP_TLS_DIR=/etc/nginx/sentinel-mcp
MCP_LOG=/var/log/nginx/intrusion-sentinel-mcp.log
MCP_LINK=/etc/nginx/sites-enabled/intrusion-sentinel-mcp
MCP_RANGES=()

# Ours only with our first line: a file of the same name that a person wrote is theirs.
mcp_site_ours() { [[ -f "$1" && ! -L "$1" && "$(head -n 1 "$1")" == "$MCP_MARK" ]]; }

# Where the site is: where one of ours already is, in either of nginx's two places, else where a new one goes.
mcp_site_file() {
  local f
  for f in "/etc/nginx/sites-available/$MCP_SITE" "/etc/nginx/conf.d/$MCP_SITE.conf"; do
    if mcp_site_ours "$f"; then echo "$f"; return 0; fi
  done
  if [[ -d /etc/nginx/sites-available ]]; then echo "/etc/nginx/sites-available/$MCP_SITE"; else echo "/etc/nginx/conf.d/$MCP_SITE.conf"; fi
}

# The link in sites-enabled is ours only when it points to our site: a file or a link of that name that a person made
# is never replaced or removed.
mcp_link_ours() { [[ -L "$MCP_LINK" && "$(readlink "$MCP_LINK")" == "$1" ]]; }

# The ranges a site of ours lets in, on one line.
mcp_site_ranges() { sed -n 's/^    allow \(.*\);$/\1/p' "$1" 2>/dev/null | tr '\n' ' ' | sed 's/ $//'; }

# The first configuration file, other than our site, in which nginx listens on port 443; nothing when there is none.
# Read from nginx's own account of its whole configuration, so an included file counts too. A listen is looked for
# anywhere on a line (a server written on one line), with or without quotes, and never in a comment. Our own site is
# left out only when it is really ours ($1 = yes).
mcp_other_site_on_443() {
  nginx -T 2>/dev/null | awk -v site="$MCP_SITE" -v ours="${1:-no}" '
    /^# configuration file / { file = $4; sub(/:$/, "", file); next }
    ours == "yes" && file ~ ("/" site "(\\.conf)?$") { next }
    { line = $0; sub(/#.*/, "", line) }
    line ~ /(^|[{;[:space:]])listen[[:space:]]+["\047]?([^;[:space:]"\047]*:)?443["\047]?([[:space:];]|$)/ { print file; exit }'
}

# A program other than nginx that listens on port 443 (another web server, a proxy in a container): its name, or
# nothing. nginx -t does not see it, and nginx would then fail to start.
mcp_other_program_on_443() {
  command -v ss >/dev/null || return 0
  ss -Hltnp 'sport = :443' 2>/dev/null | awk '
    !NF || /"nginx"/ { next }
    { if (match($0, /users:\(\("[^"]*"/)) print substr($0, RSTART + 9, RLENGTH - 10); else print "another program"; exit }' || true
}

# An earlier version gave each watch of Azure a path of its own in the site, with a key of its own (specification 012).
# The machine's own server answers for every watch now (specification 015): those paths are taken away from a site this
# install wrote, and nothing else of it changes: the addresses that may call and the certificate stay. 0: some were
# taken away. The site that works is kept aside: if nginx refuses the new one, it comes back.
mcp_site_unpublish_watches() {
  local site before after why n
  site="$(mcp_site_file)"
  mcp_site_ours "$site" || return 1
  n="$(grep -cE '^    location = /azure-mcp[a-z0-9-]*/(mcp|api/cloud) ' "$site" || true)"
  [[ "$n" =~ ^[0-9]+$ && "$n" -gt 0 ]] || return 1
  # Every step is checked: a copy or a rewrite that fails (a full disk) must never leave an empty site behind a line
  # that says all went well. The new text is made beside the site and looked at before it takes the site's place.
  before="$(mktemp)" || return 1
  after="$(mktemp)" || { rm -f "${before:?}"; return 1; }
  if ! cp -p "$site" "$before" \
     || ! sed -E -e '/^    location = \/azure-mcp[a-z0-9-]*\/(mcp|api\/cloud) /d' -e '/^    # The watches of Azure that are switched on:/d' "$before" > "$after" \
     || ! mcp_site_ours "$after" || ! grep -q '^    location = /intrusion-mcp/mcp ' "$after" \
     || ! cat "$after" > "$site"; then
    # What was there is put back if anything of it was touched.
    if [[ -s "$before" ]]; then cat "$before" > "$site" || true; fi
    rm -f "${before:?}" "${after:?}"
    echo "MCP server: the paths of the watches of Azure could not be taken away from the site (it is left as it was): look at the disk, then run install.sh again" >&2
    return 1
  fi
  rm -f "${after:?}"
  if ! why="$(nginx -t 2>&1)"; then
    cat "$before" > "$site"; rm -f "${before:?}"
    echo "MCP server: the paths of the watches of Azure could not be taken away, nginx refused the site without them (the one that was there is kept):" >&2
    printf '%s\n' "$why" | tail -3 >&2
    return 1
  fi
  rm -f "${before:?}"
  MCP_WATCH_PATHS_REMOVED=$(( (n + 1) / 2 ))
  echo "MCP server: $MCP_WATCH_PATHS_REMOVED path(s) of the watches of Azure were taken away from the site. The machine's own server answers for every watch now, with the machine's keys (intrusion_cloud_alerts)"
}

# The block to add by hand to a site of the customer's. One block: the machine's own server answers for the watches
# of a cloud too, and none of them has a path of its own.
mcp_block() { mcp_block_server; }

mcp_block_server() {
  cat <<'EOF'

  location /intrusion-mcp/ {
      modsecurity off;                 # with --with modsecurity: don't inspect our own API
      allow <AI agent address>;
      deny  all;
      proxy_pass http://127.0.0.1:8470/;
      proxy_set_header X-Real-IP $remote_addr;   # the caller's own address, for the permit of a trial
      proxy_http_version 1.1;
      proxy_buffering off;
  }
EOF
}

# The certificate's two files, on two lines: a person's, the page's, or one made here.
mcp_certificate() {
  if [[ -n "${MCP_CERT:-}" ]]; then printf '%s\n%s\n' "$MCP_CERT" "$MCP_CERT_KEY"; return 0; fi
  local dir="${DASHBOARD_DIR:-/etc/nginx/sentinel-dashboard}"
  if [[ -f "$dir/tls.crt" && -f "$dir/tls.key" ]]; then printf '%s\n%s\n' "$dir/tls.crt" "$dir/tls.key"; return 0; fi
  install -d -m 0750 "$MCP_TLS_DIR"
  if [[ ! -f "$MCP_TLS_DIR/tls.crt" ]]; then
    local san ip
    san="DNS:$(hostname),DNS:localhost"
    for ip in $(hostname -I 2>/dev/null) 127.0.0.1; do san="$san,IP:$ip"; done
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 825 -subj "/CN=$(hostname)" \
      -addext "subjectAltName=$san" -keyout "$MCP_TLS_DIR/tls.key" -out "$MCP_TLS_DIR/tls.crt" >/dev/null 2>&1 || return 1
    chmod 0600 "$MCP_TLS_DIR/tls.key"
  fi
  printf '%s\n%s\n' "$MCP_TLS_DIR/tls.crt" "$MCP_TLS_DIR/tls.key"
}

# The site's text, for the ranges given as arguments after the certificate and its key.
mcp_site_text() {
  local cert="$1" key="$2" allow="" a waf=""
  shift 2
  for a in "$@"; do allow="$allow    allow $a;"$'\n'; done
  # A directive of the ModSecurity module: written only when nginx has the module, or it refuses the whole configuration.
  if nginx_has_modsecurity; then waf="    modsecurity off;"; fi
  cat <<SITE
$MCP_MARK
# The MCP server and the API for an AI agent or an agent platform, only for the addresses below (MCP_ALLOW). The caller
# sends its own key: none is kept here.
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name _;
    ssl_certificate     $cert;
    ssl_certificate_key $key;
    ssl_protocols TLSv1.2 TLSv1.3;
    # Nothing of nginx is shown, and an idle connection is closed here, in the open, long before Azure Private Link
    # drops it without a word (about five minutes).
    server_tokens off;
    keepalive_timeout 60s;
    # A log of its own: these calls are not the sites' traffic the package reads to find attackers.
    access_log $MCP_LOG;

$allow    deny all;

$waf
    # The address nginx saw: what a caller sends under that name is never believed.
    proxy_set_header X-Real-IP \$remote_addr;
    proxy_http_version 1.1;
    proxy_buffering off;

    # Only what an AI agent calls, each asked for its key by the server. Not the monitoring page, its sign-in, or the
    # server's routes that answer without a key. One server for everything: it answers for the watches of a cloud on
    # this machine too, and none of them has a path here.
    location = /intrusion-mcp/mcp { proxy_pass http://127.0.0.1:8470/mcp; }
    location /intrusion-mcp/api/ { proxy_pass http://127.0.0.1:8470/api/; }
    location = /intrusion-mcp/a2a { proxy_pass http://127.0.0.1:8470/a2a; }
    location = /intrusion-mcp/.well-known/agent-card.json { proxy_pass http://127.0.0.1:8470/.well-known/agent-card.json; }
    location / { deny all; }
}
SITE
}

# Publishes the site for MCP_RANGES. 0: published. 1: not published, and why was said; the machine is as it was, a
# site of ours that was already there included.
mcp_site_publish() {
  local site other files why ours=no before=""
  site="$(mcp_site_file)"
  if [[ -e "$site" || -L "$site" ]]; then
    if mcp_site_ours "$site"; then ours=yes
    else echo "MCP server: not published, $site was not written by the install" >&2; return 1; fi
  fi
  if [[ "$site" == */sites-available/* && ( -e "$MCP_LINK" || -L "$MCP_LINK" ) ]] && ! mcp_link_ours "$site"; then
    echo "MCP server: not published, $MCP_LINK was not made by the install" >&2; return 1
  fi
  command -v nginx >/dev/null || dashboard_nginx || return 1
  other="$(mcp_other_site_on_443 "$ours")"
  if [[ -n "$other" ]]; then
    echo "MCP server: not published, another site already listens on port 443 ($other): add the block below to it" >&2
    mcp_block >&2
    return 1
  fi
  other="$(mcp_other_program_on_443)"
  if [[ -n "$other" ]]; then
    echo "MCP server: not published, port 443 is held by $other, not by nginx: publish /intrusion-mcp/ through that program, to http://127.0.0.1:8470/" >&2
    return 1
  fi
  files="$(mcp_certificate)" || { echo "MCP server: not published, no certificate could be made" >&2; return 1; }
  # The site that works is kept aside: if nginx refuses the new one, it comes back.
  if [[ $ours == yes ]]; then before="$(mktemp)"; cat "$site" > "$before"; fi
  mcp_site_text "$(sed -n 1p <<< "$files")" "$(sed -n 2p <<< "$files")" "${MCP_RANGES[@]}" > "$site"
  if [[ "$site" == */sites-available/* ]]; then ln -sf "$site" "$MCP_LINK"; fi
  # The reason is read before the site is removed: after, nginx -t passes and would say that all is well.
  if ! why="$(nginx -t 2>&1)"; then
    if [[ -n "$before" ]]; then
      cat "$before" > "$site"; rm -f "$before"
      echo "MCP server: not changed, nginx refused the new site (the one that was there is kept):" >&2
    else
      rm -f "$site"; if mcp_link_ours "$site"; then rm -f "$MCP_LINK"; fi
      echo "MCP server: not published, nginx refused the site:" >&2
    fi
    printf '%s\n' "$why" | tail -3 >&2
    return 1
  fi
  [[ -z "$before" ]] || rm -f "$before"
  echo "MCP server: published on port 443 for ${MCP_RANGES[*]}. It answers for the machine and for every watch of a cloud on it, with the machine's own keys"
}

# Removes a site of ours, and only that. 0: one was removed. A running nginx is told at once, also when the install
# starts nothing: a removed site must not go on being served.
mcp_site_remove() {
  local site
  site="$(mcp_site_file)"
  mcp_site_ours "$site" || return 1
  if mcp_link_ours "$site"; then rm -f "$MCP_LINK"; fi
  rm -f "$site"
  echo "MCP server: no longer published"
  mcp_site_start removed
}

# nginx takes the change: reloaded when it runs, started when a site was just published. Said when it does not.
mcp_site_start() {
  command -v nginx >/dev/null || return 0
  if systemctl is-active --quiet nginx; then
    systemctl reload nginx || echo "MCP server: nginx could not be reloaded, it still serves what it served before: sudo nginx -t" >&2
  elif [[ "${1:-}" == published ]]; then
    systemctl enable nginx >/dev/null 2>&1 || true
    systemctl start nginx || echo "MCP server: nginx does not start, the site is not served: sudo nginx -t; sudo journalctl -u nginx -n 20" >&2
  fi
  return 0
}
