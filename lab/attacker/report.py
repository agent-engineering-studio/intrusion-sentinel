"""The report of the trials of one application (specification 010, FR-018): what to fix first, and what changed.

Built from the records of the trials (trials.py): counts, names of families and of rules, paths without a query. The
worst is said first: what passed the defences and the watch did not report. For each scenario the latest trial is
compared with the one before, so a fix that worked, or a defence that got worse, shows.
"""

# The order of what a person reads: the worst outcome first.
ORDER = ("passed, not seen", "passed and seen", "stopped, not seen", "not judged", "stopped and seen")


def _families(line):
    return {name: counts for name, counts in (line.get("byFamily") or {}).items() if isinstance(counts, dict)}


def build(lines, host):
    """The report for one host from the records, oldest first. None when the host has no trial."""
    mine = [line for line in lines if isinstance(line, dict) and line.get("host") == host]
    if not mine:
        return None
    latest, before = {}, {}
    for line in mine:
        scenario = line.get("scenario")
        if scenario in latest:
            before[scenario] = latest[scenario]
        latest[scenario] = line

    signals, passed, changes = [], [], []
    for scenario, line in latest.items():
        for item in line.get("expected") or []:
            signals.append({"scenario": scenario, "trial": line.get("trial"), "rule": item.get("rule"),
                            "outcome": item.get("outcome"), "reason": item.get("reason")})
        for family, counts in _families(line).items():
            if counts.get("answered", 0) > 0:
                paths = sorted({p.get("path") for p in line.get("passed") or [] if p.get("family") == family and p.get("path")})[:5]
                passed.append({"scenario": scenario, "trial": line.get("trial"), "family": family, "passed": counts.get("answered", 0),
                               "sent": counts.get("sent", 0), "paths": paths})
        old = before.get(scenario)
        if old is None:
            continue
        was = {(e.get("rule")): e.get("outcome") for e in old.get("expected") or []}
        for item in line.get("expected") or []:
            if item.get("rule") in was and was[item.get("rule")] != item.get("outcome"):
                changes.append({"scenario": scenario, "what": item.get("rule"), "before": was[item.get("rule")], "now": item.get("outcome")})
        then = _families(old)
        for family, counts in _families(line).items():
            if family in then and then[family].get("answered", 0) != counts.get("answered", 0):
                changes.append({"scenario": scenario, "what": family, "before": f"{then[family].get('answered', 0)} passed",
                                "now": f"{counts.get('answered', 0)} passed"})

    signals.sort(key=lambda s: ORDER.index(s["outcome"]) if s["outcome"] in ORDER else len(ORDER))
    passed.sort(key=lambda p: -p["passed"])
    return {"host": host, "production": bool(mine[-1].get("production")), "trials": len(mine), "from": mine[0].get("startedAt"),
            "until": mine[-1].get("endedAt"), "signals": signals, "passed": passed, "changes": changes}


def hosts(lines):
    """The hosts that have a trial, the latest first."""
    seen = []
    for line in reversed(lines):
        if isinstance(line, dict) and isinstance(line.get("host"), str) and line["host"] not in seen:
            seen.append(line["host"])
    return seen
