#!/usr/bin/env bash
# The MCP server and the API, published by the package itself (sourced by install.sh): one more site of the nginx the
# page uses, on port 443, that serves only /intrusion-mcp/ and only to the addresses a person names.
#   MCP_ALLOW      who may call: IPv4 or IPv6 addresses or networks, separated by spaces or commas (checked by install.sh
#                  with the rules of TRUSTED_SOURCES: never the whole internet). none removes the site. Not given: the
#                  site is left as it is, published or not
#   MCP_CERT       a certificate a person holds, and
#   MCP_CERT_KEY   its key: both or neither. Without them the machine's own self-signed certificate
# Two locks: nginx lets in the ranges, and the server still asks every call for its key (X-API-Key). The site carries no
# key. It never touches a site it did not write: if another site listens on port 443, nothing is published and the block
# to add to that site is printed.

MCP_SITE=intrusion-sentinel-mcp
MCP_MARK='# Written by Intrusion Sentinel (mcp-site.sh). Changed by hand, it is overwritten.'
MCP_TLS_DIR=/etc/nginx/sentinel-mcp
MCP_RANGES=()

mcp_site_file() {
  if [[ -d /etc/nginx/sites-available ]]; then echo "/etc/nginx/sites-available/$MCP_SITE"; else echo "/etc/nginx/conf.d/$MCP_SITE.conf"; fi
}

# Ours only with our first line: a file of the same name that a person wrote is theirs.
mcp_site_ours() { [[ -f "$1" && "$(head -n 1 "$1")" == "$MCP_MARK" ]]; }

# The ranges a site of ours lets in, on one line.
mcp_site_ranges() { sed -n 's/^    allow \(.*\);$/\1/p' "$1" 2>/dev/null | tr '\n' ' ' | sed 's/ $//'; }

# The first configuration file, other than our site, in which nginx listens on port 443; nothing when there is none.
# Read from nginx's own account of its whole configuration, so an included file counts too.
mcp_other_site_on_443() {
  nginx -T 2>/dev/null | awk -v site="$MCP_SITE" '
    /^# configuration file / { file = $4; sub(/:$/, "", file); next }
    file ~ ("/" site "(\\.conf)?$") { next }
    /^[[:space:]]*listen[[:space:]]+([^;[:space:]]*:)?443([[:space:];]|$)/ { print file; exit }'
}

# The block to add by hand to a site of the customer's.
mcp_block() {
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
  if nginx_has_modsecurity; then waf="        modsecurity off;"; fi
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

$allow    deny all;

    location /intrusion-mcp/ {
$waf
        proxy_pass http://127.0.0.1:8470/;
        # The address nginx saw: what a caller sends under that name is never believed.
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_http_version 1.1;
        proxy_buffering off;
    }
    location / { return 404; }
}
SITE
}

# Publishes the site for MCP_RANGES. 0: published. 1: not published, and why was said; the machine is as it was.
mcp_site_publish() {
  local site link="/etc/nginx/sites-enabled/$MCP_SITE" other files why
  site="$(mcp_site_file)"
  if [[ -e "$site" ]] && ! mcp_site_ours "$site"; then
    echo "MCP server: not published, $site was not written by the install" >&2; return 1
  fi
  command -v nginx >/dev/null || dashboard_nginx || return 1
  other="$(mcp_other_site_on_443)"
  if [[ -n "$other" ]]; then
    echo "MCP server: not published, another site already listens on port 443 ($other): add the block below to it" >&2
    mcp_block >&2
    return 1
  fi
  files="$(mcp_certificate)" || { echo "MCP server: not published, no certificate could be made" >&2; return 1; }
  mcp_site_text "$(sed -n 1p <<< "$files")" "$(sed -n 2p <<< "$files")" "${MCP_RANGES[@]}" > "$site"
  [[ -d /etc/nginx/sites-enabled ]] && ln -sf "$site" "$link"
  # The reason is read before the site is removed: after, nginx -t passes and would say that all is well.
  if ! why="$(nginx -t 2>&1)"; then
    rm -f "$site" "$link"
    echo "MCP server: not published, nginx refused the site:" >&2
    printf '%s\n' "$why" | tail -3 >&2
    return 1
  fi
  echo "MCP server: published on port 443 for ${MCP_RANGES[*]}"
}

# Removes a site of ours, and only that. 0: one was removed.
mcp_site_remove() {
  local site
  site="$(mcp_site_file)"
  mcp_site_ours "$site" || return 1
  rm -f "$site" "/etc/nginx/sites-enabled/$MCP_SITE"
  echo "MCP server: no longer published"
}

# nginx takes the change: reloaded when it runs, started when a site was just published.
mcp_site_start() {
  command -v nginx >/dev/null || return 0
  if systemctl is-active --quiet nginx; then systemctl reload nginx || true
  elif [[ "${1:-}" == published ]]; then systemctl enable nginx >/dev/null 2>&1 || true; systemctl start nginx || true; fi
}
