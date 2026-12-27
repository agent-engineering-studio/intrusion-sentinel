#!/usr/bin/env bash
# Checks in the lab that a person's ban is lifted only by a person (specs/001-protect-person-bans), on lab-01 only.
#
#   make lab-check-bans        about a minute, with the lab running (make lab-up); once an hour, since it asks
#                              for 11 actions and the agents may ask for 20 an hour
#
# It launches three scenarios of the console: ssh-fast (203.0.113.20: an agent may ban it alone), web-exploit
# (203.0.113.9) and port-scan (203.0.113.6), which share a hosting provider: a person decides the ban of its network. The agent is lab-01's own REST API, called inside the
# container with the lab key, which is never printed. The person is xrc-actions, as on a real server. At the end, also
# after a failure, it starts CrowdSec again and removes the bans it put, by id (CrowdSec's own automatic bans on the
# same addresses go too). Exits 0 if every check passes.
set -uo pipefail

LAB=intrusion-lab-server
CONSOLE=http://127.0.0.1:8090
SSH_IP=203.0.113.20 WEB_IP=203.0.113.9 WEB_NET=203.0.113.0/24 NET=203.0.113.0/27
RUN="lab-bans-$(date +%s)"
FAIL=0; MINE=""; CROWDSEC_STOPPED=""; HAND=""

in_lab() { docker exec -i "$LAB" "$@"; }
field() { python3 -I -c 'import json,sys
try: print(json.load(sys.stdin).get(sys.argv[1]) or "")
except Exception: print("")' "$1"; }
api() { # path, [JSON]: the key goes from the container's environment to curl's stdin, never on a command line
  in_lab sh -c 'printf "X-API-Key: %s\n" "$LAB_API_KEY" | curl -s --max-time 30 -H @- -H "Content-Type: application/json" ${2:+--data-binary "$2"} "http://127.0.0.1:8470$1"' _ "$@"
}
stop() { echo "lab-check-bans: $*" >&2; exit 2; }
check() { # description, wanted, found
  if [[ "$2" == "$3" ]]; then echo "ok    $1"; else echo "FAIL  $1: expected '$2', found '$3'"; FAIL=1; fi
}

# The ids of the active bans on exactly this address or network, by CrowdSec's own answer.
bans_on() {
  in_lab xrc-crowdsec covering "$1" | python3 -I -c 'import json,sys
print(" ".join(str(d["id"]) for a in json.load(sys.stdin) for d in a["decisions"] or []
  if d["value"] == sys.argv[1] and d["origin"] == "cscli" and not d["duration"].startswith("-") and d["duration"] != "0s"))' "$1"
}
count() { bans_on "$1" | wc -w | tr -d ' '; }

ask() { # action, target: an agent asks; the action's id in ID
  local answer rid="$RUN-$RANDOM$RANDOM"
  answer=$(api /api/actions '{"action":"'"$1"'","target":"'"$2"'","hours":1,"requestId":"'"$rid"'","reason":"make lab-check-bans"}')
  ID=$(printf '%s' "$answer" | field id)
  [[ -n "$ID" ]] || { echo "FAIL  $1 $2: ${answer:0:300}"; FAIL=1; ID=none; return; }
  # The toolkit answers with an open request when there is one: someone else's is not ours to decide.
  if [[ "$(printf '%s' "$answer" | field requestId)" != "$rid" ]]; then
    echo "FAIL  $1 $2: a request of someone else is already open ($ID)"; FAIL=1; ID=none; exit 1
  fi
  MINE="$MINE $ID"
}
status_of() { api "/api/actions/$1" | field status; }
becomes() { # description, id, status: within a minute
  local now="" end=$((SECONDS + 60))
  [[ "$2" != none ]] || { check "$1" "$3" "no request"; return; }
  while (( SECONDS < end )); do
    now=$(status_of "$2"); [[ "$now" == "$3" ]] && break
    case "$now" in applied|refused|failed|rejected|undone|expired) [[ "$3" == undone && "$now" == applied ]] || break ;; esac
    sleep 1
  done
  check "$1" "$3" "$now"
}
approve() { printf 's\n' | in_lab xrc-actions approve "$1" >/dev/null 2>&1; }
person() { in_lab xrc-actions "$@" >/dev/null 2>&1; }

cleanup() {
  trap - EXIT INT TERM
  [[ -z "$CROWDSEC_STOPPED" ]] || start_crowdsec
  local id s
  for id in $MINE; do
    s=$(status_of "$id")
    case "$s" in
      queued|awaiting-approval) person reject "$id" ;;
      applied) person undo "$id" ;;  # an applied unblock has nothing to undo: xrc-actions says so and changes nothing
    esac
  done
  [[ -z "$HAND" ]] || in_lab xrc-crowdsec lift "$NET" $HAND >/dev/null 2>&1
  local left="$(bans_on "$SSH_IP")$(bans_on "$WEB_NET")$(bans_on "$NET")"
  [[ -z "$left" ]] || { echo "FAIL  bans left on lab-01: sudo xrc-crowdsec blocks"; FAIL=1; }
  [[ "$FAIL" == 0 ]] && echo "All checks passed." || echo "Some checks failed."
  exit "$FAIL"
}
start_crowdsec() {
  in_lab systemctl start crowdsec
  local i
  for i in $(seq 30); do in_lab cscli lapi status >/dev/null 2>&1 && break; sleep 1; done
  CROWDSEC_STOPPED=""
}

# ---- before starting: the lab, and nothing of someone else's in the way ----
command -v docker >/dev/null && command -v python3 >/dev/null || stop "docker and python3 are needed"
[[ "$(docker inspect -f '{{.State.Running}}' "$LAB" 2>/dev/null)" == true ]] || stop "the lab is not running: make lab-up"
[[ "$(curl -s --max-time 5 "$CONSOLE/api/target" | field mode)" == lab ]] || stop "the console is not aimed at lab-01: nothing done"
in_lab grep -q '^cmd_covering' /usr/local/sbin/xrc-crowdsec || stop "lab-01 runs an older version: make lab-up"
in_lab systemctl is-active --quiet crowdsec || stop "CrowdSec is not running on lab-01"
for target in "$SSH_IP" "$WEB_IP" "$WEB_NET" "$NET"; do
  [[ "$(count "$target")" == 0 ]] || stop "$target is already banned on lab-01: remove that ban first (sudo xrc-crowdsec blocks)"
done

scenario() {
  local i
  curl -s --max-time 10 -X POST "$CONSOLE/api/scenarios/$1/run" | grep -q '"id"' || stop "the console did not start $1 (is another attack running?)"
  for i in $(seq 90); do
    curl -s --max-time 5 "$CONSOLE/api/runs" | python3 -I -c 'import json,sys; sys.exit(bool(json.load(sys.stdin)["running"]))' && return
    sleep 1
  done
  stop "$1 did not end"
}
echo "attacks: ssh-fast, web-exploit, port-scan"
scenario ssh-fast
scenario web-exploit
scenario port-scan
sleep 3
trap cleanup EXIT INT TERM

echo "1. an agent corrects its own ban"
ask block-address "$SSH_IP"; becomes "the agent bans the SSH attacker" "$ID" applied
ask unblock "$SSH_IP"; first=$ID; becomes "the agent lifts it alone" "$ID" applied
check "no ban is left" 0 "$(count "$SSH_IP")"

echo "2. and again"
ask block-address "$SSH_IP"; becomes "the agent bans it again" "$ID" applied
ask unblock "$SSH_IP"; check "the second unblock is a new request" new "$([[ "$ID" != "$first" ]] && echo new || echo "$first")"
becomes "it is applied" "$ID" applied
check "no ban is left" 0 "$(count "$SSH_IP")"

echo "3. a person's ban waits for a person"
ask block-network "$WEB_IP"; check "the ban of the web attacker's network waits" awaiting-approval "$(status_of "$ID")"
approve "$ID"; becomes "a person approves it" "$ID" applied
ask unblock "$WEB_IP"; check "the agent's unblock of one address in it waits" awaiting-approval "$(status_of "$ID")"
sleep 5
check "the ban is still active" 1 "$(count "$WEB_NET")"

echo "4. the person decides"
person reject "$ID"; becomes "rejected" "$ID" rejected
check "the ban stays" 1 "$(count "$WEB_NET")"
ask unblock "$WEB_IP"; approve "$ID"; becomes "asked again and approved" "$ID" applied
check "the ban is gone" 0 "$(count "$WEB_NET")"

echo "5. an agent's ban and a network banned by hand"
ask block-address "$SSH_IP"; ban=$ID; becomes "the agent bans the SSH attacker" "$ID" applied
in_lab xrc-crowdsec block "$NET" --hours 1 --reason "make lab-check-bans" >/dev/null 2>&1
HAND=$(bans_on "$NET"); check "a person bans its network by hand" 1 "$(count "$NET")"
ask unblock "$SSH_IP"; becomes "the agent's unblock starts to wait" "$ID" awaiting-approval
check "both bans are active" "1 1" "$(count "$SSH_IP") $(count "$NET")"
person reject "$ID"

echo "6. a person undoes the agent's ban only"
person undo "$ban"; becomes "undone" "$ban" undone
check "the network's ban alone is active" "0 1" "$(count "$SSH_IP") $(count "$NET")"
if in_lab systemctl is-active --quiet crowdsec-firewall-bouncer; then
  sleep 12  # the bouncer reads CrowdSec every 10 seconds
  in_lab sh -c '{ nft list ruleset; ipset list; } 2>/dev/null' | grep -qF "${NET%/*}" && found=yes || found=no
  check "the firewall still holds the network" yes "$found"
else
  echo "--    the firewall: not checked, the bouncer is off on lab-01"
fi
in_lab xrc-crowdsec lift "$NET" $HAND >/dev/null 2>&1 && HAND=""

echo "7. with CrowdSec stopped nothing is lifted"
ask block-address "$SSH_IP"; becomes "the agent bans the SSH attacker" "$ID" applied
CROWDSEC_STOPPED=yes; in_lab systemctl stop crowdsec
ask unblock "$SSH_IP"; becomes "its unblock waits" "$ID" awaiting-approval
start_crowdsec
check "the ban is still active" 1 "$(count "$SSH_IP")"
