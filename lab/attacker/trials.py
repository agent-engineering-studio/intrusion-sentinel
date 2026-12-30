"""The record of a trial (specification 010, contracts/trial-record.md): facts only, one JSON line for each trial.

No key, no code of a permit, no text of a payload and no body of an answer is ever written here.
"""
import json
import os
import re
import threading
import time
from pathlib import Path

FILE = Path(os.environ.get("TRIALS_FILE", "/lab/trials/trials.jsonl"))
ENDED_BY = ("finished", "person", "errors", "permit", "limit")
OUTCOMES = ("stopped and seen", "passed and seen", "stopped, not seen", "passed, not seen", "not judged")
REASONS = (None, "source-missing", "logs-late", "address-banned", "stopped-early", "not-applicable", "place-hidden", "address-unknown")
_lock = threading.Lock()
_SAFE = re.compile(r"[^A-Za-z0-9/._~-]")


def new_id(number, now=None):
    return time.strftime("t-%Y%m%d-", time.gmtime(now)) + f"{number % 10000:04d}"


def clean_path(path):
    """The path of a request that passed: no query, no payload, only plain characters, at most 120."""
    return _SAFE.sub("_", str(path).split("?", 1)[0].split("#", 1)[0])[:120] or "/"


def clean_text(text, most=120):
    """A name given by another machine or by a tool: printable, one line, cut."""
    return "".join(c if c.isprintable() and c not in "<>\"'`\\" else "_" for c in str(text))[:most]


def record(trial, scenario, host, production, operator, permit_expires_at, started_at, ended_at, sender, ended_by,
           seen_from=None, by_family=None, passed=(), expected=()):
    if ended_by not in ENDED_BY:
        raise ValueError("unknown end of a trial")
    for item in expected:
        if item["outcome"] not in OUTCOMES or item.get("reason") not in REASONS:
            raise ValueError("unknown outcome")
    return {
        "trial": trial, "scenario": clean_text(scenario, 60), "host": clean_text(host, 253), "production": bool(production),
        "operator": clean_text(operator) if operator else None, "permitExpiresAt": permit_expires_at,
        "startedAt": started_at, "endedAt": ended_at, "endedBy": ended_by, "from": seen_from,
        "sent": sender.sent, "answered": sender.answered, "refused": sender.refused, "noAnswer": sender.no_answer,
        "errors": sender.errors,
        "byFamily": {clean_text(name, 40): {k: int(v) for k, v in counts.items() if k in ("sent", "refused", "answered", "notApplicable")}
                     for name, counts in (by_family or {}).items()},
        "passed": [{"family": clean_text(p["family"], 40), "path": clean_path(p["path"]), "status": int(p["status"])}
                   for p in list(passed)[:50]],
        "expected": [{"rule": clean_text(e["rule"], 60), "outcome": e["outcome"], "reason": e.get("reason"),
                      "judgedAt": e.get("judgedAt")} for e in expected],
    }


def append(line, file=None):
    file = Path(file or FILE)
    with _lock:
        file.parent.mkdir(parents=True, exist_ok=True)
        with open(file, "a", encoding="utf-8") as out:
            out.write(json.dumps(line, ensure_ascii=True) + "\n")


def read(file=None, most=500):
    file = Path(file or FILE)
    if not file.is_file():
        return []
    out = []
    for text in file.read_text(encoding="utf-8").splitlines()[-most:]:
        try:
            line = json.loads(text)
        except json.JSONDecodeError:
            continue
        if isinstance(line, dict) and isinstance(line.get("trial"), str):
            out.append(line)
    # A trial is written when its sending ends and again when it is judged: the last line of a trial is the trial.
    last = {line["trial"]: n for n, line in enumerate(out)}
    return [line for n, line in enumerate(out) if last[line["trial"]] == n]
