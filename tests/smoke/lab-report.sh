#!/usr/bin/env bash
# Checks in the lab the report of the tests (specs/002-lab-test-report), on lab-01 only.
#
#   make lab-check-report      about five minutes, with the lab running (make lab-up); not twice within ten minutes:
#                              fail2ban must have forgotten the SSH attacker of the run before
#
# It launches five scenarios of the console and reads what intrusion_lab_report says of them. The agent is lab-01's own MCP server,
# called inside the container with the lab key, which is never printed. It stops Falco for one scenario and starts it again, also after
# a failure. Exits 0 if every check passes.
set -uo pipefail

LAB=intrusion-lab-server
CONSOLE=http://127.0.0.1:8090
SSH_IP=203.0.113.20 INSIDE_IP=198.51.100.213
RECORD=/var/lib/lab-runs/runs.jsonl
FAIL=0; FALCO=""

in_lab() { docker exec -i "$LAB" "$@"; }
stop() { echo "lab-check-report: $*" >&2; exit 2; }
check() { # description, wanted, found
  if [[ "$2" == "$3" ]]; then echo "ok    $1"; else echo "FAIL  $1: expected '$2', found '$3'"; FAIL=1; fi
}
call() { # path, JSON: the key goes from the container's environment to curl's stdin, never on a command line
  in_lab sh -c 'printf "X-API-Key: %s\n" "$LAB_API_KEY" | curl -s --max-time 30 -H @- -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" ${2:+--data-binary "$2"} "http://127.0.0.1:8470$1"' _ "$@"
}
report() { # the tool's answer, as JSON
  call /mcp '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"intrusion_lab_report","arguments":{"top":20}}}' | python3 -I -c '
import json, sys
text = sys.stdin.read()
lines = [l[5:] for l in text.splitlines() if l.startswith("data:")] or [text]
try: print(json.loads(lines[-1])["result"]["content"][0]["text"])
except Exception: print("{}")'
}
# One field of a run, from the report on stdin: "state", or a field of its first test.
of_run() {
  python3 -I -c '
import json, sys
try: runs = json.load(sys.stdin).get("runs", [])
except Exception: runs = []
run = next((r for r in runs if r["runId"] == sys.argv[1]), None)
if run is None: print("no run")
elif sys.argv[2] in run: print(json.dumps(run[sys.argv[2]]) if isinstance(run[sys.argv[2]], list) else run[sys.argv[2]])
else: print(",".join(sorted({str(t[sys.argv[2]]) for t in run["tests"]})) or "no test")' "$1" "$2"
}
start_falco() {
  in_lab systemctl start "$FALCO" && sleep 3 && in_lab systemctl is-active --quiet "$FALCO" && FALCO=""
}
lab_only() { # the console reads its target at each launch: so does this
  [[ "$(curl -s --max-time 5 "$CONSOLE/api/target" | python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("mode"))' 2>/dev/null)" == lab ]]
}
cleanup() {
  trap - EXIT; trap '' INT TERM  # a second Ctrl-C does not leave Falco stopped
  [[ -z "$FALCO" ]] || start_falco || { echo "FAIL  Falco did not start again: systemctl start $FALCO on lab-01"; FAIL=1; }
  [[ "$FAIL" == 0 ]] && echo "All checks passed." || echo "Some checks failed."
  exit "$FAIL"
}

# ---- before starting: the lab, as the checks expect it ----
command -v docker >/dev/null && command -v python3 >/dev/null || stop "docker and python3 are needed"
[[ "$(docker inspect -f '{{.State.Running}}' "$LAB" 2>/dev/null)" == true ]] || stop "the lab is not running: make lab-up"
lab_only || stop "the console is not aimed at lab-01: nothing done"
call /mcp '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | grep -q intrusion_lab_report || stop "lab-01 does not offer the report (an older version?): make lab-up"
guardians=$(call /api/guardians)
state() { printf '%s' "$guardians" | python3 -I -c 'import json,sys
g = next((g for g in json.load(sys.stdin)["guardians"] if g["name"] == sys.argv[1]), {})
print(g.get("status"), g.get("mode"))' "$1" 2>/dev/null; }
[[ "$(state modsecurity)" == "ok detection" ]] || stop "ModSecurity is not in detection on lab-01 ($(state modsecurity)): this check starts from there"
[[ "$(state crowdsec-bouncer)" != "ok blocking" ]] || stop "CrowdSec's bouncer is on: this check starts with it off"
[[ "$(state falco)" == ok* ]] || stop "Falco does not run on lab-01"
for ip in "$SSH_IP" "$INSIDE_IP"; do
  ! in_lab fail2ban-client status sshd | grep -qwF "$ip" || stop "$ip is still banned by fail2ban: wait ten minutes"
done
unit=$(in_lab systemctl list-units --type=service --state=active --plain --no-legend 'falco*' | awk '$1 !~ /falcoctl/ {print $1; exit}')
[[ -n "$unit" ]] || stop "Falco's service was not found"

scenario() { # scenario: launches it, waits for its end; its run id in RUN
  local i
  lab_only || stop_now "the console is not aimed at lab-01 any more: $1 not launched"
  curl -s --max-time 10 -X POST "$CONSOLE/api/scenarios/$1/run" | grep -q '"id"' || stop_now "the console did not start $1 (is another attack running?)"
  for i in $(seq 120); do
    curl -s --max-time 5 "$CONSOLE/api/runs" | python3 -I -c 'import json,sys; sys.exit(bool(json.load(sys.stdin)["running"]))' && break
    sleep 1
  done
  RUN=$(in_lab tail -n 1 "$RECORD" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["run"])' 2>/dev/null) || RUN=""
  [[ -n "$RUN" ]] || stop_now "$1 left no record"
  ENDED=$SECONDS
  echo "      $1: $RUN"
}
stop_now() { echo "FAIL  $*"; FAIL=1; exit 1; }
judged() { # run id, when it ended: within two minutes of the end
  local now=""
  while :; do
    now=$(report | of_run "$1" state)
    [[ "$now" == judged || "$now" == nothing-to-detect ]] && return
    (( SECONDS - $2 < 120 )) || { check "$1 is judged within two minutes" judged "$now"; return; }
    sleep 5
  done
}
is() { check "$1" "$4" "$(printf '%s' "$REPORT" | of_run "$2" "$3")"; } # description, run id, field, wanted

trap cleanup EXIT
trap 'echo "FAIL  interrupted"; FAIL=1; exit 130' INT TERM
echo "attacks: ssh-fast twice, web-exploit, vpn-wrong-key"
scenario ssh-fast; first=$RUN
scenario ssh-fast; again=$RUN
scenario web-exploit; web=$RUN
scenario vpn-wrong-key; vpn=$RUN; vpn_end=$ENDED
judged "$vpn" "$vpn_end"
REPORT=$(report)

echo "1. a password attack that fail2ban stops"
is "detected and blocked" "$first" outcome detected-and-blocked
is "by fail2ban" "$first" blockedBy fail2ban
echo "2. web exploits, with a web firewall that only watches"
is "detected, not blocked" "$web" outcome detected-not-blocked
is "the finding" "$web" finding waf-detection-only
is "the fix" "$web" fix waf-enable-blocking
echo "3. the same password attack at once"
is "proves nothing" "$again" outcome inconclusive
is "already banned" "$again" reason already-banned

echo "4. an intruder inside, with Falco stopped"
FALCO=$unit; in_lab systemctl stop "$unit"
sleep 45  # the toolkit reads the guardians again after 30 seconds
scenario inside; inside=$RUN; inside_end=$ENDED
sleep 45
start_falco || stop_now "Falco did not start again"
judged "$inside" "$inside_end"
REPORT=$(report)
is "a gap of a guardian" "$inside" outcome missed-guardian-gap
is "Falco" "$inside" gapGuardian falco
is "stopped" "$inside" gapState stopped

echo "5. with Falco back, the judgement stays"
sleep 40
REPORT=$(report)
is "the same outcome" "$inside" outcome missed-guardian-gap

echo "6. a knock on the VPN with an unknown key"
is "nothing to detect" "$vpn" state nothing-to-detect
is "nothing unexpected" "$vpn" unexpectedSignals "[]"

echo "7. lab-01 cannot write the record"
in_lab sh -c ": >> $RECORD" 2>/dev/null && found=written || found=refused
check "writing is refused" refused "$found"
