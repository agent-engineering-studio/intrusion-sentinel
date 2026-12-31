"""What a trial's expected signal became (specification 010, data-model.md): the console's own count of what was stopped,
next to what the watch of Azure reported in `GET /api/cloud`.

Pure: it takes the watch's answer as a dictionary and gives an outcome. What the watch says is text from another machine:
only its rule names, times, counts and addresses are read, and nothing of it is shown without cleaning.
"""
import datetime

# The source of Azure each rule reads, and how many requests the rule needs before it says anything.
RULES = {
    "exploring-requests": ("app-insights", 21),
    "request-sql-injection": ("app-insights", 3),
    "waf-sql-injection": ("waf", 1),
}
# How far a signal's times may be from the trial's, in seconds: the clocks of two machines, and a request on its way.
SLACK = 120


def when(text):
    """A time of the watch's answer, or None."""
    try:
        return datetime.datetime.fromisoformat(str(text).replace("Z", "+00:00")).timestamp()
    except (ValueError, TypeError):
        return None


def _details(signal):
    details = signal.get("details")
    return [str(v) for v in details.values()] if isinstance(details, dict) else []


def _names(signal, address):
    texts = [str(signal.get("subject", ""))] + _details(signal)
    return any(address in text.replace(",", " ").split() or address == text for text in texts)


def _has_an_address(signal):
    text = " ".join([str(signal.get("subject", ""))] + _details(signal))
    return any(part.count(".") == 3 and part.replace(".", "").isdigit() for part in text.replace(",", " ").split())


def judge(rule, facts, report, started, ended, seen_from, waited_enough):
    """(outcome, reason) for one expected signal, or None while the logs may still arrive.

    facts: sent, answered (requests the application answered and nothing stopped), applicable, endedBy, banned (the
    first request was refused as the last of the trial before). report: the watch's answer, or None when it gave none.
    started, ended: the trial's times, in seconds. waited_enough: the wait for Azure's logs is over.
    """
    source, needs = RULES[rule]
    if not facts.get("applicable", True):
        return "not judged", "not-applicable"
    if facts.get("banned"):
        return "not judged", "address-banned"
    if facts.get("endedBy") != "finished" and facts.get("sent", 0) < needs:
        return "not judged", "stopped-early"
    if not isinstance(report, dict):
        return "not judged", "source-missing"
    off, sources, signals = (report.get(k) if isinstance(report.get(k), list) else [] for k in ("rulesOff", "sources", "signals"))
    if rule in off:
        return "not judged", "source-missing"
    state = next((s for s in sources if isinstance(s, dict) and s.get("id") == source), None)
    if state is None or state.get("status") not in ("ok", "silent"):
        return "not judged", "source-missing"

    passed = facts.get("answered", 0) > 0
    hidden = False
    for signal in signals:
        if not isinstance(signal, dict) or signal.get("rule") != rule:
            continue
        first, last = when(signal.get("first")), when(signal.get("last"))
        if first is None or last is None or last < started - SLACK or first > ended + SLACK:
            continue
        if seen_from and _names(signal, seen_from):
            return ("passed and seen" if passed else "stopped and seen"), None
        if not _has_an_address(signal):
            # The log hides the address and names a place. Ours alone when it counts no more than we sent.
            try:
                alone = int(signal.get("count", 0)) <= facts.get("sent", 0)
            except (TypeError, ValueError):
                alone = False
            if alone:
                return ("passed and seen" if passed else "stopped and seen"), None
            hidden = True
    if hidden:
        return "not judged", "place-hidden"
    delivered = when(state.get("lastData"))
    if delivered is not None and delivered >= ended:
        return ("passed, not seen" if passed else "stopped, not seen"), None
    return ("not judged", "logs-late") if waited_enough else None
