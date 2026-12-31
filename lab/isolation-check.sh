#!/usr/bin/env bash
# Checks that the lab is isolated as designed, before an agent works on it (docs/ai-agents.md, "Before a new sandbox").
#   lab/isolation-check.sh --static   reads lab/docker-compose.yml only (no Docker needed): used by the CI
#   lab/isolation-check.sh            also tries, from inside the running containers, to reach the internet
# By design only two containers have a way out, through the "console" network: the attacker (it publishes the console
# on the Mac's localhost and runs the external web scenarios a person arms) and the tunnel. lab-01 and Metasploit must
# have none: every network they are on is internal.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
COMPOSE="$HERE/docker-compose.yml"
OUTSIDE_ALLOWED="attacker tunnel"
fail=0

# 1. The compose file: every network of a container not allowed out is internal.
python3 -I - "$COMPOSE" "$OUTSIDE_ALLOWED" <<'PY' || fail=1
import sys, re
path, allowed = sys.argv[1], set(sys.argv[2].split())
text = open(path).read()

# A small reader for this file's shape (two-space indentation), so the check needs no YAML library.
def block(name, src):
    m = re.search(r'^' + re.escape(name) + r':\s*\n((?:[ \t].*\n|\s*\n)*)', src, re.M)
    return m.group(1) if m else ""

def children(src, indent):
    out, cur = {}, None
    for line in src.splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        m = re.match(r'^ {%d}([A-Za-z0-9_-]+):(.*)$' % indent, line)
        if m:
            cur = m.group(1); out[cur] = [m.group(2)]
        elif cur:
            out[cur].append(line)
    return out

nets = children(block("networks", text), 2)
internal = {n for n, lines in nets.items() if any(re.search(r'internal:\s*true', l) for l in lines)}
services = children(block("services", text), 2)
bad = []
for svc, lines in services.items():
    body = "\n".join(lines[1:]) + "\n"
    m = re.search(r'^    networks:\s*\n((?: {6,}.*\n)*)', body, re.M)
    used = re.findall(r'^ {6}([A-Za-z0-9_-]+):', m.group(1), re.M) if m else ["default"]
    for n in used:
        if n not in internal and svc not in allowed:
            bad.append(f"{svc} is on network '{n}', which is not internal: it could reach the internet")
for b in bad:
    print("FAIL", b)
if not services:
    print("FAIL no services read from", path); sys.exit(1)
if bad:
    sys.exit(1)
print("ok   compose: only", " and ".join(sorted(allowed)), "have a network with a way out")
PY

# 2. The two tools of a trial (specification 010) run as a user that reaches the forwarder only, and no tool starts
#    before that is proven: the image makes the user, and trial.py closes its way out and tries it at every start.
if grep -q 'useradd --system --no-create-home --shell /usr/sbin/nologin trialtool' "$HERE/attacker/Dockerfile" \
   && grep -q '"--uid-owner", TOOL_USER, "-j", "TRIALTOOL"' "$HERE/attacker/trial.py" \
   && grep -q '"-d", forwarder.ADDRESS, "!", "--dport", str(CONSOLE_PORT), "-j", "ACCEPT"' "$HERE/attacker/trial.py" \
   && grep -q '\[table, "-A", chain, "-j", "REJECT"\]' "$HERE/attacker/trial.py" \
   && [[ "$(grep -c 'close_tools_way_out()' "$HERE/attacker/trial.py")" -ge 2 ]] \
   && grep -q 'preexec_fn=_as_tool()' "$HERE/attacker/trial.py"; then
  echo "ok   attacker: the trial's tools run as a user that reaches the forwarder only"
else
  echo "FAIL attacker: the trial's tools are not confined to the loopback (lab/attacker/Dockerfile, trial.py)"; fail=1
fi

# 3. The running lab: lab-01 and Metasploit cannot open a connection to the internet.
if [[ "${1:-}" != --static ]]; then
  for c in intrusion-lab-server intrusion-lab-metasploit; do
    if ! docker inspect "$c" >/dev/null 2>&1; then echo "skip $c is not running (make lab-up)"; continue; fi
    # A public resolver's address, so the test needs no DNS: any answer at all means a way out.
    if docker exec "$c" sh -c 'command -v curl >/dev/null && exec curl -s -o /dev/null --max-time 5 http://1.1.1.1/ || exec timeout 5 bash -c "exec 3<>/dev/tcp/1.1.1.1/80"' >/dev/null 2>&1; then
      echo "FAIL $c reached the internet (1.1.1.1:80)"; fail=1
    else
      echo "ok   $c cannot reach the internet"
    fi
  done
fi

exit "$fail"
