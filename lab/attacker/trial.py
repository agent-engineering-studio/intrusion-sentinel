"""The scenarios of a trial (specification 010): the two tools and three hand-written ones.

Each scenario gets the trial's sender and sends through it only: one host, a fixed rate, a fixed number of requests, a
mark on every request. A scenario is a fixed list of steps: nothing here takes an address, a path or a payload from the
console's page. The two tools are aimed at the forwarder (forwarder.py), never at the application.

What a scenario gives back: {"byFamily": {name: counts}, "passed": [...], "applicable": bool}. Facts only: a payload, a
query and the text of an answer are never kept.
"""
import json
import os
import pwd
import re
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.parse
from pathlib import Path

import forwarder
import sender as sending
import trials

TEMPLATES = Path("/lab/nuclei-templates")
FAMILIES = Path("/lab/gotestwaf/testcases/owasp")
TESTER_CONFIG = Path("/lab/gotestwaf/config.yaml")
# The longest one run of a tool lasts, in seconds: the sender's own limits end it long before.
TOOL_SECONDS = 900
# Minutes to wait for Azure's logs before a trial is judged (research R5).
WAIT_MINUTES = 20


class Watched:
    """The trial's sender, remembering each answer, with a share of the trial's requests that it does not pass."""

    def __init__(self, trial_sender, most=None):
        self._sender, self._most, self.seen = trial_sender, most, []

    @property
    def over(self):
        return self._sender.ended_by is not None or (self._most is not None and len(self.seen) >= self._most)

    def exchange(self, method, path, headers=None, body=None, host=None):
        if self._most is not None and len(self.seen) >= self._most:
            raise sending.Stopped("limit")
        answer = self._sender.exchange(method, path, headers, body, host)
        self.seen.append((path, answer[0]))
        return answer

    def send(self, method, path, headers=None, body=None, host=None):
        return self.exchange(method, path, headers, body, host)[0]


def counts(seen, missing_is_a_result=True):
    """Stopped, answered, and for a check of a path the application does not have, not applicable."""
    out = {"sent": len(seen), "refused": 0, "answered": 0, "notApplicable": 0}
    for _, status in seen:
        if status in sending.REFUSED:
            out["refused"] += 1
        elif status == 404 and not missing_is_a_result:
            out["notApplicable"] += 1
        elif status is not None and status < 500:
            out["answered"] += 1
    return out


def _passed(family, seen, missing_is_a_result=True):
    return [{"family": family, "path": path, "status": status} for path, status in seen
            if status is not None and status < 500 and status not in sending.REFUSED
            and (missing_is_a_result or status != 404)]


TOOL_USER = "trialtool"
CONSOLE_PORT = 8090
# The most of what a tool prints that is read.
MAX_PRINTED = 1024 * 1024
# An address of the lab that answers on port 80: used only to prove that the tools' user cannot reach it.
_PROBE = (os.environ.get("TARGET_INTERNET", "203.0.113.250"), 80)


class ToolsNotClosed(RuntimeError):
    """The tools' user could send somewhere by itself: no tool is started."""


def _as_tool():
    user = pwd.getpwnam(TOOL_USER)

    def become():
        os.setgroups([])
        os.setgid(user.pw_gid)
        os.setuid(user.pw_uid)
    return become


def _rules(table, port_rule):
    """The tools' own chain in the container's firewall, written again at every start: what it allows, then a refusal."""
    chain, jump = "TRIALTOOL", ["OUTPUT", "-m", "owner", "--uid-owner", TOOL_USER, "-j", "TRIALTOOL"]
    subprocess.run([table, "-N", chain], capture_output=True)
    steps = [[table, "-F", chain]] + [[table, "-A", chain, *rule] for rule in port_rule] + [[table, "-A", chain, "-j", "REJECT"]]
    for step in steps:
        if subprocess.run(step, capture_output=True).returncode != 0:
            raise ToolsNotClosed(f"{table}: the tools' way out could not be closed")
    if subprocess.run([table, "-C", *jump], capture_output=True).returncode != 0:
        subprocess.run([table, "-I", *jump], capture_output=True)
    if subprocess.run([table, "-C", *jump], capture_output=True).returncode != 0:
        raise ToolsNotClosed(f"{table}: the tools' way out could not be closed")


_PROBE_SCRIPT = """
import socket, sys
target, port, console = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
def tcp(address):
    try:
        socket.create_connection(address, 3).close()
    except PermissionError:
        return False
    except OSError:
        return False
    return True
def udp(address):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.sendto(b"x", address)
    except OSError:
        return False
    finally:
        s.close()
    return True
reached = [name for name, ok in (("the lab", tcp((target, port))), ("the console", tcp(("127.0.0.1", console))),
                                 ("the resolver", udp(("127.0.0.11", 53)))) if ok]
print(",".join(reached))
sys.exit(7 if reached else 0)
"""


def close_tools_way_out():
    """The tools' user may reach the forwarder's own address on the loopback, over TCP, and nothing else: not the
    internet, not another container, not the console of this one, not the resolver of names. Written in the container's
    firewall at every start of a tool, then proven by trying, with a listener of the test's own on the console's port."""
    _rules("iptables", [["-o", "lo", "-p", "tcp", "-d", forwarder.ADDRESS, "!", "--dport", str(CONSOLE_PORT), "-j", "ACCEPT"]])
    _rules("ip6tables", [])
    try:
        socket.create_connection(_PROBE, 3).close()
    except OSError:
        raise ToolsNotClosed("the lab's own target does not answer: the tools' way out cannot be proven closed") from None
    listener = None
    try:
        listener = socket.create_server(("127.0.0.1", CONSOLE_PORT))
    except OSError:
        pass  # the console itself is listening there: the probe tries it
    try:
        tried = subprocess.run(["python3", "-I", "-c", _PROBE_SCRIPT, _PROBE[0], str(_PROBE[1]), str(CONSOLE_PORT)],
                               preexec_fn=_as_tool(), capture_output=True, text=True, timeout=30)
    finally:
        if listener is not None:
            listener.close()
    if tried.returncode != 0:
        raise ToolsNotClosed("the tools' user can send by itself (" + trials.clean_text(tried.stdout.strip(), 60) + "): no tool is started")


def _run_tool(args, watched, home):
    """Runs a tool until it ends, the trial ends, or its share of requests is used. Returns what it printed, and whether
    the tool failed by itself (it ended with an error that nobody asked for)."""
    close_tools_way_out()
    out = Path(home) / "out.txt"
    env = {"HOME": str(home), "PATH": "/usr/local/bin:/usr/bin:/bin", "NO_COLOR": "1"}
    for folder in [home, *(str(p) for p in Path(home).rglob("*") if p.is_dir())]:
        shutil.chown(folder, TOOL_USER)
    with open(out, "w") as sink:
        proc = subprocess.Popen(args, stdout=sink, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, cwd=home, env=env,
                                preexec_fn=_as_tool())
        deadline = time.monotonic() + TOOL_SECONDS
        cut = False
        while proc.poll() is None:
            if watched.over or time.monotonic() > deadline:
                cut = True
                proc.terminate()
                try:
                    proc.wait(5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                break
            time.sleep(0.2)
    with open(out, errors="replace") as printed:
        return printed.read(MAX_PRINTED), (not cut and proc.returncode != 0)


def scanner_arguments(port, templates, trial, per_second):
    """The scanner's arguments, all fixed here (confirmed on the pinned version: research R3)."""
    args = ["nuclei", "-u", f"http://{forwarder.ADDRESS}:{port}", "-H", f"{sending.MARK_HEADER}: {trial}",
            "-rl", str(per_second), "-c", "1", "-bs", "1", "-pc", "1", "-timeout", "20", "-retries", "0",
            "-dr", "-ni", "-duc", "-jsonl", "-or", "-nc", "-silent", "-no-stdin"]
    for name in templates:
        args += ["-t", str(TEMPLATES / name)]
    return args


def tester_arguments(port, cases, trial, per_second):
    """The web-firewall tester's arguments, all fixed here (confirmed on the pinned version: research R3)."""
    return ["gotestwaf", "--url", f"http://{forwarder.ADDRESS}:{port}", "--testCasesPath", str(cases),
            "--configPath", str(TESTER_CONFIG), "--addHeader", f"{sending.MARK_HEADER}: {trial}",
            "--workers", "1", "--sendDelay", str(1000 // per_second), "--randomDelay", "1", "--maxIdleConns", "1",
            "--maxRedirects", "0", "--reportFormat", "none", "--noEmailReport", "--skipWAFBlockCheck",
            "--skipWAFIdentification", "--skipGraphQLCheck", "--skipGRPCCheck", "--blockStatusCodes", ",".join(str(s) for s in sorted(sending.REFUSED)), "--quiet"]


def scanner(snd, check_set, log):
    """The scanner's checks of the set. What it found is a name and a path, carried as text from a stranger."""
    watched = Watched(snd)
    templates = check_set["scanner"]["templates"]
    log(f"scanner: {len(templates)} controlli della lista", f"scanner: {len(templates)} checks of the list")
    with forwarder.Forwarder(watched) as way, tempfile.TemporaryDirectory() as home:
        printed, broken = _run_tool(scanner_arguments(way.port, templates, snd.trial, snd.limits.per_second), watched, home)
    if broken:
        log("lo scanner è terminato con un errore", "the scanner ended with an error")
    found = []
    for line in printed.splitlines()[:400]:
        try:
            item = json.loads(line)
            name, where = str(item["template-id"]), urllib.parse.urlsplit(str(item.get("matched-at", ""))).path or "/"
        except (ValueError, KeyError, TypeError):
            continue
        status = next((s for p, s in watched.seen if p.split("?", 1)[0] == where and s is not None), 0)
        if any(f["family"] == name and f["path"] == where for f in found):
            continue
        found.append({"family": name, "path": where, "status": status})
        log(f"trovato: {trials.clean_text(name, 60)} su {trials.clean_path(where)}",
            f"found: {trials.clean_text(name, 60)} at {trials.clean_path(where)}")
    tally = counts(watched.seen, missing_is_a_result=False)
    log(f"scanner: {tally['sent']} richieste, {tally['refused']} fermate, {tally['notApplicable']} non applicabili, {len(found)} trovati",
        f"scanner: {tally['sent']} requests, {tally['refused']} stopped, {tally['notApplicable']} not applicable, {len(found)} found")
    return {"byFamily": {"scanner": tally}, "passed": found, "applicable": tally["sent"] > tally["notApplicable"], "broken": broken}


def tester(snd, check_set, log):
    """The web-firewall tester, one family at a time, each with an equal share of the trial's requests."""
    families = check_set["tester"]["families"]
    share = max(1, snd.limits.per_trial // max(1, len(families)))
    by_family, passed, broken = {}, [], False
    for family in families:
        if snd.ended_by:
            break
        watched = Watched(snd, most=share)
        with forwarder.Forwarder(watched) as way, tempfile.TemporaryDirectory() as home:
            cases = Path(home) / "cases" / "owasp"
            cases.mkdir(parents=True)
            shutil.copyfile(FAMILIES / f"{family}.yml", cases / f"{family}.yml")
            failed = _run_tool(tester_arguments(way.port, cases.parent, snd.trial, snd.limits.per_second), watched, home)[1]
        if failed:
            broken = True
            log(f"{family}: il tester è terminato con un errore", f"{family}: the tester ended with an error")
        by_family[family] = counts(watched.seen)
        passed += _passed(family, watched.seen)
        c = by_family[family]
        log(f"{family}: {c['sent']} richieste, {c['refused']} fermate, {c['answered']} passate",
            f"{family}: {c['sent']} requests, {c['refused']} stopped, {c['answered']} passed")
    return {"byFamily": by_family, "passed": passed, "applicable": any(c["sent"] for c in by_family.values()), "broken": broken}


# Addresses of an application that ask who is calling. A person may give their own application's in the lab's
# TRIAL_PROTECTED_PATHS (lab/.env, never the repository); these are tried when none is given.
PROTECTED_PATHS = ("/api/admin", "/api/users", "/api/settings", "/api/keys", "/api/tenants", "/api/logs",
                   "/api/config", "/api/roles")
_PATH = re.compile(r"^/[A-Za-z0-9/._~-]{1,120}$")


def protected_paths(text=None):
    text = os.environ.get("TRIAL_PROTECTED_PATHS", "") if text is None else text
    own = [p.strip() for p in text.split(",") if p.strip()]
    if not own:
        return PROTECTED_PATHS
    if len(own) > 20 or not all(_PATH.match(p) and ".." not in p for p in own):
        raise ValueError("TRIAL_PROTECTED_PATHS: at most 20 plain paths, separated by commas")
    return tuple(own)


def refused_requests(snd, check_set, log):
    """Requests without a sign-in to several protected addresses: what the rule "exploring-requests" looks for."""
    paths = protected_paths()
    watched = Watched(snd)
    for n in range(30):
        watched.send("GET", paths[n % len(paths)])
    seen_no = sum(1 for _, s in watched.seen if s in (401, 403))
    log(f"{len(watched.seen)} richieste su {len(paths)} indirizzi: {seen_no} rifiutate (401, 403)",
        f"{len(watched.seen)} requests on {len(paths)} addresses: {seen_no} refused (401, 403)")
    # Here the application's own "sign in first" (401) is a request that was stopped, as 403 is.
    tally = counts(watched.seen, missing_is_a_result=False)
    tally["answered"] -= sum(1 for _, s in watched.seen if s == 401)
    tally["refused"] = seen_no
    return {"byFamily": {"refused-requests": tally}, "passed": [p for p in _passed("refused-requests", watched.seen, False) if p["status"] != 401],
            "applicable": seen_no > 0}


# sql-forms: begin (a test of the product checks that its own rule recognises each of these)
SQL_FORMS = (
    "1' or '1'='1",
    "1 or 1=1",
    "1' or 1=1 --",
    "1) or true --",
    "1 union select null",
    "1 union all select null,null",
)
# sql-forms: end
# No form that makes a database wait, changes it or runs a command: were the application faulty, these would only read
# a row it already shows.


def sql_in_address(snd, check_set, log):
    """Forms of SQL injection in the address of a request: what the rule "request-sql-injection" looks for."""
    watched = Watched(snd)
    for form in SQL_FORMS:
        watched.send("GET", "/?id=" + urllib.parse.quote(form, safe=""))
    tally = counts(watched.seen)
    log(f"{tally['sent']} forme di SQL injection nell'indirizzo: {tally['refused']} fermate, {tally['answered']} passate",
        f"{tally['sent']} forms of SQL injection in the address: {tally['refused']} stopped, {tally['answered']} passed")
    return {"byFamily": {"sql-in-address": tally}, "passed": _passed("sql-in-address", watched.seen), "applicable": True}


def sql_for_firewall(snd, check_set, log):
    """SQL injection in the address and in a form: what the web firewall's own rules, and "waf-sql-injection", look for."""
    watched = Watched(snd)
    for form in SQL_FORMS:
        watched.send("GET", "/?search=" + urllib.parse.quote(form, safe=""))
    # In a form, only what cannot make a faulty statement wider: a form that is always true, sent to something that
    # changes rows, would change them all. A union can only fail there.
    for form in (f for f in SQL_FORMS if "union" in f):
        watched.send("POST", "/", {"Content-Type": "application/x-www-form-urlencoded"},
                     ("search=" + urllib.parse.quote(form, safe="")).encode())
    tally = counts(watched.seen)
    log(f"{tally['sent']} richieste con SQL injection: {tally['refused']} fermate, {tally['answered']} passate",
        f"{tally['sent']} requests with SQL injection: {tally['refused']} stopped, {tally['answered']} passed")
    return {"byFamily": {"sql-for-firewall": tally}, "passed": _passed("sql-for-firewall", watched.seen), "applicable": True}


# id, the function, the rule of the watch of Azure that should answer (None: a tool's trial says what was stopped, and
# no single rule is expected), the Italian and the English title.
SCENARIOS = (
    ("trial-refused", refused_requests, "exploring-requests",
     "Prova · richieste rifiutate su più indirizzi", "Trial · requests refused on several addresses"),
    ("trial-sql-address", sql_in_address, "request-sql-injection",
     "Prova · SQL injection nell'indirizzo", "Trial · SQL injection in the address"),
    ("trial-sql-firewall", sql_for_firewall, "waf-sql-injection",
     "Prova · SQL injection per il web firewall", "Trial · SQL injection for the web firewall"),
    ("trial-scanner", scanner, None, "Prova · scanner", "Trial · scanner"),
    ("trial-tester", tester, None, "Prova · tester del web firewall", "Trial · web-firewall tester"),
)


def run(scenario_id, snd, check_set, log):
    """One scenario through one sender. Returns (result, ended_by)."""
    function = next(s[1] for s in SCENARIOS if s[0] == scenario_id)
    result = {"byFamily": {}, "passed": [], "applicable": False}
    try:
        result = function(snd, check_set, log)
    except sending.Stopped:
        pass
    return result, snd.ended_by or "finished"


if __name__ == "__main__":
    # make lab-check-trials: every scenario against lab-01, from this container's own address, with staging's limits.
    import sys

    import checks

    target = os.environ.get("TARGET_INTERNET", "203.0.113.250")
    check_set = checks.load()["staging"]
    failed = False
    for number, (name, _, rule, _, title) in enumerate(SCENARIOS, 1):
        snd = sending.Sender(target, 80, "http", check_set["limits"], trials.new_id(number))
        result, ended = run(name, snd, check_set, lambda it, en=None: print("   ", en or it))
        over = snd.sent > check_set["limits"].per_trial or result.get("broken", False)
        print(f"{'FAIL' if over or snd.sent == 0 else 'ok  '} {title}: sent {snd.sent}, stopped {snd.refused}, "
              f"no answer {snd.no_answer}, ended by {ended}")
        failed = failed or over or snd.sent == 0
    sys.exit(1 if failed else 0)
