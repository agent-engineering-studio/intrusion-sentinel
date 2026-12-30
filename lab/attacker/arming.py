"""The desk of the trials (specification 010): who may start one, against what, and what is written of it.

Outside the lab a trial starts only with a permit: a code that an administrator of the watching server got on its page,
after signing in with Microsoft Entra ID. The desk asks that server whether the code holds before arming, before every
trial and every minute of a running one, and the host the server names must also be in the lab's own TRIAL_TARGETS.
No answer is a no. The address of the watching server and its key come from the lab's settings (lab/.env), which a
person writes: the console's page gives a code and nothing else.

Every start names its target and, for an armed application, carries the permit's code again: who reaches the console
without the code (another program on the machine, an AI agent, a page of another site) starts nothing outside the lab.

With no permit the same scenarios run against lab-01, as every scenario of the lab does.
"""
import hmac
import http.client
import ipaddress
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import compare
import sender as sending
import trial
import trials

CHECK_EVERY = 60          # seconds between two checks of the permit while a trial runs
WAIT_SECONDS = trial.WAIT_MINUTES * 60
ASK_WATCH_EVERY = 60
LAB = "lab"               # the target a start names for lab-01


def call(method, url, key, body=None):
    """One request to the watching server: (status, the JSON object it answered or None). HTTPS only; no redirect is
    followed to another place with the key. Whatever goes wrong is no answer."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return None, None
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method=method, headers={"X-API-Key": key, "Content-Type": "application/json"})
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=15) as response:
            return response.status, _object(response.read(256 * 1024))
    except urllib.error.HTTPError as ex:
        return ex.code, None
    except (OSError, ValueError, http.client.HTTPException):
        return None, None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _object(raw):
    try:
        value = json.loads(raw)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def api_base(address):
    """The watching server's API from any of the addresses its page shows; None when it is not an HTTPS address."""
    text = str(address or "").strip().rstrip("/")
    for tail in ("/api", "/mcp"):
        if text.endswith(tail):
            text = text[: -len(tail)]
    parsed = urllib.parse.urlsplit(text)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.query or parsed.fragment:
        return None
    return text + "/api"


def public_address(text):
    """Whether the watching server saw the lab's check come from an address of the internet: not its own proxy's, and
    not one of a private network, which no log of Azure would name."""
    try:
        address = ipaddress.ip_address(str(text))
    except ValueError:
        return False
    private = any(address in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))
    return not (private or address.is_loopback or address.is_link_local or address.is_unspecified)


class Desk:
    def __init__(self, allowed_hosts, check_sets, server=None, key=None, watch=None, watch_key=None, lab_target="203.0.113.250",
                 ask=call, clock=time.time, sleep=time.sleep, keep=trials.append, audit=lambda *a, **k: None, sender=sending.Sender,
                 count=0):
        self._allowed = {h.strip().lower() for h in allowed_hosts if h.strip()}
        self._sets, self._lab = check_sets, lab_target
        self._server, self._key = api_base(server), key or ""
        self._watch, self._watch_key = api_base(watch) or self._server, watch_key or key or ""
        self._ask, self._clock, self._sleep, self._keep, self._audit, self._sender = ask, clock, sleep, keep, audit, sender
        self._lock = threading.Lock()
        self._code = None
        self._permit = None      # what the watching server said of the code: operator, host, production, watch, expiresAt, seenFrom
        self._running = None     # the sender of the trial that runs now
        self._count = count      # trials already written: a mark is not used twice after a restart
        self._last_stopped = {}  # host -> whether the last request of the trial before was stopped

    # -- the permit ---------------------------------------------------------------------------------------------------

    def _check(self, code):
        """What the watching server says of a code now: (permit, None) or (None, why not)."""
        if not self._server or not self._key:
            return None, "the lab has no watching server set (TRIAL_SERVER and TRIAL_SERVER_KEY in lab/.env)"
        status, answer = self._ask("POST", self._server + "/trial-permits/check", self._key, {"code": code})
        if status != 200 or answer is None:
            return None, "the watching server did not answer about the permit"
        if answer.get("holds") is not True:
            return None, "the permit does not hold: " + trials.clean_text(answer.get("reason", "unknown"), 40)
        host = str(answer.get("host", "")).lower()
        if host not in self._allowed:
            return None, f"{trials.clean_text(host, 80)} is not in TRIAL_TARGETS of this lab"
        expires = compare.when(answer.get("expiresAt"))
        if expires is None or expires <= self._clock():
            return None, "the permit does not hold: expired"
        return {"operator": trials.clean_text(answer.get("operator", "")), "host": host, "production": answer.get("production") is True,
                "watch": trials.clean_text(answer.get("watch", ""), 64), "expiresAt": _stamp(expires), "expires": expires,
                "seenFrom": trials.clean_text(answer.get("seenFrom", ""), 45),
                "sharedWithProduction": answer.get("watchAlsoReadsProduction") is True}, None

    def arm(self, code):
        code = str(code or "").strip()
        if not 16 <= len(code) <= 64 or not code.isalnum():
            return None, "not a code of a permit"
        permit, error = self._check(code)
        if permit is None:
            self._audit("trial-refused", reason=error)
            return None, error
        with self._lock:
            self._code, self._permit = code, permit
        self._audit("trial-armed", host=permit["host"], production=permit["production"], operator=permit["operator"], until=permit["expiresAt"])
        return self.state(), None

    def disarm(self):
        with self._lock:
            was, self._code, self._permit = self._permit, None, None
            running = self._running
        if running is not None:
            running.stop("permit")
        if was:
            self._audit("trial-disarmed", host=was["host"], operator=was["operator"])

    def state(self):
        """For the console's page. Never the key or the code."""
        with self._lock:
            permit = dict(self._permit) if self._permit else None
            running = self._running is not None
        if permit:
            permit.pop("expires")
            return {"armed": True, "running": running, "set": True, **permit}
        return {"armed": False, "running": running, "set": self._server is not None and bool(self._key), "host": None}

    # -- a trial ------------------------------------------------------------------------------------------------------

    def _refuse(self, scenario_id, error, armed=None):
        self._audit("trial-refused", scenario=trials.clean_text(scenario_id, 60), reason=error,
                    host=armed["host"] if armed else None, operator=armed["operator"] if armed else None)
        return None, error

    def start(self, scenario_id, log, target=LAB, code=None):
        """Starts one scenario against the target the caller names: "lab", or the armed host with the permit's code.
        Returns (trial id, None) or (None, why not)."""
        with self._lock:
            kept, armed, busy = self._code, self._permit, self._running is not None
        if not any(s[0] == scenario_id for s in trial.SCENARIOS):
            return self._refuse(scenario_id, "unknown scenario", armed)
        if busy:
            return self._refuse(scenario_id, "a trial is already running: one at a time", armed)
        if armed is None and target != LAB:
            return self._refuse(scenario_id, "no permit is armed: a trial goes to lab-01 only")
        if armed is not None and target == LAB:
            return self._refuse(scenario_id, "a permit is armed: disarm before a trial on lab-01", armed)
        permit = None
        if armed is not None:
            # The one who presses the button holds the code: the page that armed, not whoever reaches the console.
            if target != armed["host"] or not isinstance(code, str) or not hmac.compare_digest(code.encode(), kept.encode()):
                return self._refuse(scenario_id, "a trial of this application needs its permit's code again", armed)
            permit, error = self._check(kept)
            if permit is None or permit["host"] != armed["host"]:
                self.disarm()
                return self._refuse(scenario_id, error or "the permit is for another application", armed)
        with self._lock:
            if self._running is not None:
                return self._refuse(scenario_id, "a trial is already running: one at a time", armed)
            self._count += 1
            number = trials.new_id(self._count, self._clock())
            if permit is None:
                check_set = self._sets["staging"]
                snd = self._sender(self._lab, 80, "http", check_set["limits"], number)
            else:
                check_set = self._sets["production" if permit["production"] else "staging"]
                # The code's limits for this kind of application, whatever the set says.
                limits = sending.limits_for(permit["production"], tuple(check_set["limits"]))
                snd = self._sender(permit["host"], 443, "https", limits, number)
            self._running = snd
        self._audit("trial-started", trial=number, scenario=scenario_id, host=snd.host, operator=permit["operator"] if permit else None)
        threading.Thread(target=self._run, args=(scenario_id, snd, check_set, permit, kept, log), daemon=True).start()
        return number, None

    def stop(self):
        with self._lock:
            running = self._running
        if running is not None:
            running.stop("person")
            self._audit("trial-stop-asked", trial=running.trial, host=running.host)
        return running is not None

    def _guard(self, snd, permit, code, done):
        """While a trial runs outside the lab: it ends with the permit's time, and when the server stops saying yes.
        A guard that fails ends the trial: a trial never runs unwatched."""
        try:
            asked = self._clock()
            while not done.wait(1):
                now = self._clock()
                if now >= permit["expires"]:
                    return snd.stop("permit")
                if now - asked >= CHECK_EVERY:
                    asked = now
                    if self._check(code)[0] is None:
                        return snd.stop("permit")
        except Exception:
            snd.stop("permit")

    def _run(self, scenario_id, snd, check_set, permit, code, log):
        started = self._clock()
        done = threading.Event()
        if permit is not None:
            threading.Thread(target=self._guard, args=(snd, permit, code, done), daemon=True).start()
        try:
            result, ended_by = trial.run(scenario_id, snd, check_set, log)
        except Exception as ex:  # a scenario that fails is said, and its trial is still written
            log(f"errore: {trials.clean_text(ex)}", f"error: {trials.clean_text(ex)}")
            result, ended_by = {"byFamily": {}, "passed": [], "applicable": False}, snd.ended_by or "errors"
        finally:
            done.set()
            with self._lock:
                self._running = None
        ended = self._clock()
        banned = bool(snd.first_stopped and self._last_stopped.get(snd.host))
        self._last_stopped[snd.host] = snd.last_stopped
        operator = permit["operator"] if permit else None
        rule = next(s[2] for s in trial.SCENARIOS if s[0] == scenario_id)

        def write(expected):
            self._keep(trials.record(snd.trial, scenario_id, snd.host, bool(permit and permit["production"]), operator,
                                     permit["expiresAt"] if permit else None, _stamp(started), _stamp(ended), snd, ended_by,
                                     seen_from=permit["seenFrom"] if permit else None, by_family=result["byFamily"],
                                     passed=result["passed"], expected=expected))

        # Written as soon as the sending ends: the wait for Azure's logs may last twenty minutes, and a trial that sent
        # requests has its record whatever happens after.
        waiting = permit is not None and rule is not None
        write([{"rule": rule, "outcome": "not judged", "reason": "logs-late", "judgedAt": None}] if waiting else [])
        self._audit("trial-ended", trial=snd.trial, scenario=scenario_id, host=snd.host, operator=operator, ended_by=ended_by, sent=snd.sent)
        if not waiting:
            return
        facts = {"sent": snd.sent, "answered": sum(c.get("answered", 0) for c in result["byFamily"].values()),
                 "applicable": result.get("applicable", True), "endedBy": ended_by, "banned": banned}
        try:
            outcome, reason = self._judge(rule, facts, permit, started, ended, log)
        except Exception:  # an answer of the watch that cannot be read is no verdict, never a wrong one
            outcome, reason = "not judged", "source-missing"
        # The same trial again, with its verdict: who reads the records keeps the last line of a trial.
        write([{"rule": rule, "outcome": outcome, "reason": reason, "judgedAt": _stamp(self._clock())}])
        self._audit("trial-judged", trial=snd.trial, rule=rule, outcome=outcome, reason=reason)

    def _judge(self, rule, facts, permit, started, ended, log):
        """Asks the watch every minute, up to the wait for Azure's logs, and stops at the first answer that decides."""
        if not public_address(permit["seenFrom"]):
            # The watching server did not see the lab's own address (its proxy does not pass it on): no signal could
            # be told from a stranger's.
            log("esito: non giudicato (il server non ha visto l'indirizzo del lab)", "outcome: not judged (the server did not see the lab's address)")
            return "not judged", "address-unknown"
        log(f"attendo i log di Azure per «{rule}», fino a {trial.WAIT_MINUTES} minuti",
            f"waiting for Azure's logs for \"{rule}\", up to {trial.WAIT_MINUTES} minutes")
        deadline = ended + WAIT_SECONDS
        while True:
            status, report = self._ask("GET", self._watch + "/cloud?hours=1", self._watch_key) if self._watch else (None, None)
            if status != 200 or (report is not None and permit["watch"] and report.get("name") != permit["watch"]):
                report = None
            last = self._clock() >= deadline
            decided = compare.judge(rule, facts, report, started, ended, permit["seenFrom"], last or report is None)
            if decided is not None:
                outcome, reason = decided
                log(f"esito: {outcome}" + (f" ({reason})" if reason else ""), f"outcome: {outcome}" + (f" ({reason})" if reason else ""))
                return decided
            self._sleep(ASK_WATCH_EVERY)


def _stamp(seconds):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))
