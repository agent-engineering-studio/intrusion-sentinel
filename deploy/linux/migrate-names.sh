#!/usr/bin/env bash
# Moves a host installed with version 0.8.0 or earlier to the names Intrusion Sentinel uses from 0.9.0:
#   xrcopilotlab-intrusion-mcp -> intrusion-sentinel   (service, /opt, /etc, /var/lib)
#   xrcopilot-intrusion        -> intrusion-sentinel   (the system user and group)
#   xrcopilotlab-*             -> sentinel-*           (the other units, folders and files)
#   xrcopilotlab               -> sentinel             (/etc/modsecurity/sentinel, CrowdSec's whitelist name)
# Run by install.sh before anything else; does nothing on a host that has no old name. Keeps every key, setting,
# record and decision: folders and files are renamed, never recreated, and the text of the toolkit's own
# configuration files is rewritten with the new names. Idempotent: a second run finds nothing to do.
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
PENDING=/run/intrusion-sentinel.migrated

if [[ "${1:-}" == --finish ]]; then
  [[ -f "$PENDING" ]] || exit 0
  while IFS= read -r u; do
    [[ -z "$u" || "$u" == intrusion-sentinel.service ]] || systemctl start "$u" >/dev/null 2>&1 || echo "  $u did not start: systemctl status $u" >&2
  done < "$PENDING"
  if command -v nginx >/dev/null 2>&1 && systemctl is-active --quiet nginx; then
    if nginx -t >/dev/null 2>&1; then systemctl reload nginx; else echo "  nginx -t fails after the rename: nginx -t shows why" >&2; fi
  fi
  systemctl is-active --quiet crowdsec 2>/dev/null && { systemctl reload crowdsec >/dev/null 2>&1 || true; }
  # Their configuration names the new paths now: rsyslog (the egress log), unbound (the VPN's resolver), fail2ban, Falco.
  for svc in rsyslog unbound fail2ban falco-modern-bpf falco-bpf falco-kmod falco; do
    systemctl is-active --quiet "$svc" 2>/dev/null || continue
    systemctl restart "$svc" >/dev/null 2>&1 || echo "  $svc did not restart: systemctl status $svc" >&2
  done
  rm -f "$PENDING"
  exit 0
fi

OLD_USER=xrcopilot-intrusion
NEW_USER=intrusion-sentinel
ROOTS=(/etc /opt /var/lib /var/log /var/cache /var/www /run /usr/local/sbin /usr/local/bin)

newname() {
  sed -e 's/XrCopilotLab\.Intrusion\.Mcp/IntrusionSentinel/g' -e 's/xrcopilotlab-intrusion-mcp/intrusion-sentinel/g' -e 's/xrcopilotlab-intrusion/intrusion-sentinel/g' -e 's/xrcopilot-intrusion/intrusion-sentinel/g' \
      -e 's/xrcopilotlab-/sentinel-/g' -e 's/xrcopilotlab/sentinel/g' <<<"$1"
}

# The service's settings live in /opt, not /etc, and install.sh keeps the customer's file as it is: the old paths in it
# (the geolocation databases, the egress log) would name files that have moved, and the addresses would lose their place.
# Only those two paths change. Called also when nothing else is left to migrate: 0.9.0-0.9.3 left them behind.
migrate_settings() {
  local f="${1:-/opt/intrusion-sentinel/appsettings.Production.json}"
  [[ -f "$f" ]] && grep -qE '/opt/xrcopilotlab-intrusion-mcp/|/var/log/xrcopilotlab-' "$f" || return 0
  perl -pi -e 's{/opt/xrcopilotlab-intrusion-mcp/}{/opt/intrusion-sentinel/}g; s{/var/log/xrcopilotlab-}{/var/log/sentinel-}g' "$f"
  echo "  $f: old paths updated (geolocation databases, egress log)"
}

# Everything with an old name, deepest first, so a folder is renamed after what it contains.
mapfile -t OLD < <(find "${ROOTS[@]}" -xdev \( -name '*xrcopilotlab*' -o -name '*xrcopilot-intrusion*' \) 2>/dev/null \
  | awk '{ print gsub("/", "/"), $0 }' | sort -rn | cut -d' ' -f2-)
if [[ ${#OLD[@]} -eq 0 ]] && ! id -u "$OLD_USER" >/dev/null 2>&1; then migrate_settings; exit 0; fi

echo "migrating from the old names (xrcopilotlab) to Intrusion Sentinel's"

# 1. Stop the old units, remembering which were enabled and which were running.
enabled=(); active=()
if command -v systemctl >/dev/null 2>&1; then
  mapfile -t units < <(find /etc/systemd/system -maxdepth 1 -type f -name 'xrcopilotlab*' -printf '%f\n' 2>/dev/null)
  for u in "${units[@]}"; do
    systemctl is-enabled --quiet "$u" 2>/dev/null && enabled+=("$(newname "$u")")
    systemctl is-active --quiet "$u" 2>/dev/null && active+=("$(newname "$u")")
    systemctl disable "$u" >/dev/null 2>&1 || true
    # A one-shot that stays "active" (vpn-init, egress-sets) is not stopped, only renamed: the VPN requires it, so
    # stopping it would take the VPN down, and with it an SSH session that came in through the VPN.
    if [[ "$(systemctl show -p RemainAfterExit --value "$u" 2>/dev/null)" != yes ]]; then
      systemctl stop "$u" >/dev/null 2>&1 || true
    fi
  done
fi

# 2. The user and the group: renamed, so the files they own keep belonging to them.
if id -u "$OLD_USER" >/dev/null 2>&1 && ! id -u "$NEW_USER" >/dev/null 2>&1; then
  usermod -l "$NEW_USER" -d "/home/$NEW_USER" "$OLD_USER"
  getent group "$OLD_USER" >/dev/null && groupmod -n "$NEW_USER" "$OLD_USER"
fi

# 3. Folders and files.
for path in "${OLD[@]}"; do
  [[ -e "$path" || -L "$path" ]] || continue
  dir="$(dirname "$path")"; base="$(basename "$path")"; target="$dir/$(newname "$base")"
  if [[ -e "$target" || -L "$target" ]]; then
    echo "  kept $target, left $path as it was" >&2
  elif [[ -L "$path" ]]; then
    # A link (sites-enabled, multi-user.target.wants): it points at a name that changed too.
    ln -s "$(newname "$(readlink "$path")")" "$target" && rm -f "$path"
  else
    mv "$path" "$target"
  fi
done

# 4. The text of the toolkit's configuration files: paths, unit names, the user.
#    Every text file under /etc that names them (nginx, unbound, rsyslog, Suricata, Falco, CrowdSec, fail2ban, units,
#    sudoers...), except the account files, which usermod and groupmod already changed.
mapfile -t texts < <(grep -rlIs -e xrcopilotlab -e xrcopilot-intrusion /etc /usr/local/sbin /usr/local/bin 2>/dev/null || true)
for f in "${texts[@]}"; do
  [[ -f "$f" && ! -L "$f" ]] || continue
  case "$f" in /etc/passwd*|/etc/shadow*|/etc/group*|/etc/gshadow*|/etc/subuid*|/etc/subgid*) continue ;; esac
  if [[ "$f" == /etc/sudoers.d/* ]]; then
    tmp="$(mktemp)"; newname "$(cat "$f")" > "$tmp"
    if visudo -cqf "$tmp" >/dev/null 2>&1; then cat "$tmp" > "$f"; else echo "  $f: not rewritten (visudo refused it)" >&2; fi
    rm -f "$tmp"
  else
    perl -pi -e 's/XrCopilotLab\.Intrusion\.Mcp/IntrusionSentinel/g; s/XRCopilotLab/Intrusion Sentinel/g; s/xrcopilotlab-intrusion-mcp/intrusion-sentinel/g; s/xrcopilotlab-intrusion/intrusion-sentinel/g; s/xrcopilot-intrusion/intrusion-sentinel/g; s/xrcopilotlab-/sentinel-/g; s/xrcopilotlab/sentinel/g' "$f"
  fi
done
migrate_settings

# 5. Enable again what was enabled. What was running starts with `--finish`, which install.sh runs once the new program
#    is in place: started now, a unit would run the old program's path, which no longer exists.
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
  for u in "${enabled[@]}"; do systemctl enable "$u" >/dev/null 2>&1 || true; done
fi
printf '%s\n' "${active[@]}" > "$PENDING"
echo "migration done"
