#!/usr/bin/env bash
# PreToolUse hook: refuses a shell command that can open a connection and names an address outside the lab's scope (see CLAUDE.md and
# docs/ai-agents.md), and writes each refusal to .claude/audit/scope.jsonl for review.
# In scope: loopback, the lab's networks (RFC 5737 198.51.100.0/24, 203.0.113.0/24, 192.0.2.0/24, and 10.77.0.0/24),
# the Docker service names of the lab, and a short list of hosts needed to build (NuGet, GitHub for git).
# It is a guard rail, not a security boundary: the sandbox's egress rules are what really stop traffic.
set -euo pipefail

input="$(cat)"
cmd="$(printf '%s' "$input" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("tool_input",{}).get("command",""))')"

refuse() {
  local reason="$1"
  local dir="${CLAUDE_PROJECT_DIR:-.}/.claude/audit"
  mkdir -p "$dir"
  python3 - "$dir/scope.jsonl" "$reason" "$cmd" <<'PY'
import json, sys, datetime
path, reason, cmd = sys.argv[1:4]
with open(path, "a") as f:
    f.write(json.dumps({"time": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                        "event": "refused", "reason": reason, "command": cmd}) + "\n")
PY
  echo "Out of scope (CLAUDE.md): $reason. Only the lab's networks are in scope; ask the person instead." >&2
  exit 2
}

# Only a command that can open a connection is checked: a network tool, an interpreter, docker run/exec, git's remote
# commands, bash's /dev/tcp. An address that is only text (a commit message, a PR body, a document) is not traffic.
net='(^|[^A-Za-z0-9_.-])(curl|wget|nc|ncat|netcat|socat|ssh|scp|sftp|rsync|telnet|ftp|ping|ping6|traceroute|tracepath|mtr|dig|nslookup|host|nmap|masscan|hydra|openssl|python3?|node|ruby|perl|php|pwsh|powershell)([^A-Za-z0-9_.-]|$)|docker[[:space:]]+(run|exec)|git[[:space:]]+(clone|fetch|pull|push|ls-remote|remote)|/dev/(tcp|udp)/'
printf '%s' "$cmd" | grep -qE "$net" || exit 0

# IPv4 addresses named in the command.
for ip in $(printf '%s' "$cmd" | grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' || true); do
  case "$ip" in
    127.*|0.0.0.0|198.51.100.*|203.0.113.*|192.0.2.*|10.77.0.*) ;;
    *) refuse "address $ip is outside the lab" ;;
  esac
done

# URLs named in the command: only localhost, the lab's containers and the hosts the build needs.
for host in $(printf '%s' "$cmd" | grep -oE '\b(https?|wss?|ftp|ssh)://[^/:" '"'"']+' | sed -E 's#^[a-z]+://##' || true); do
  case "$host" in
    localhost|127.*|lab-01|server|attacker|tunnel|metasploit|intrusion-lab-*) ;;
    198.51.100.*|203.0.113.*|192.0.2.*|10.77.0.*) ;;
    api.nuget.org|*.nuget.org|github.com|api.github.com|*.githubusercontent.com) ;;
    *) refuse "host $host is outside the lab" ;;
  esac
done

exit 0
