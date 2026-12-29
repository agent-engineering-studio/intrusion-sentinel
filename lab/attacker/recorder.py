"""The record of the lab's runs: what was launched against lab-01, facts only, one JSON object per line.

lab-01 mounts the file read-only and compares it with its own logs (intrusion_lab_report). The format is in
specs/002-lab-test-report/contracts/run-record.md. Nothing here is a judgement, and no path, body, account, password or
log text is ever written: identifiers from expectations.json, times and counts. Runs against an external server are not
recorded: scenarios.py makes no Run for them.
"""
import hashlib
import json
import os
import secrets
import threading
import time

PATH = os.path.join(os.environ.get("LAB_RUNS_DIR", "/lab/runs"), "runs.jsonl")
# Whole runs, below what lab-01 reads (2,000 lines, 1 MiB): its limits never cut a file written here.
MAX_RUNS = 200
MAX_LINES = 1800
MAX_BYTES = 900 * 1024
KINDS = ("accepted", "refused", "noAnswer")

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "expectations.json"), "rb") as _f:
    _raw = _f.read()
EXPECTATIONS = json.loads(_raw)
VERSION = hashlib.sha256(_raw).hexdigest()
_BY_ID = {s["scenario"]: s for s in EXPECTATIONS["scenarios"]}
_lock = threading.Lock()


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class Run:
    """One launch. A scenario that chains others records one step for each of them."""

    def __init__(self, log):
        self.id = "run-" + secrets.token_hex(6)
        self._log = log
        self._step = 0
        self._counts = None
        self._failed = False

    def observe(self, kind, times=1):
        if self._counts is not None:
            self._counts[kind] += times

    def fail(self):
        """The attack could not be launched (no Metasploit, no VPN configuration)."""
        self._failed = True

    def step(self, scenario_id, fn):
        self._step += 1
        self._counts = dict.fromkeys(KINDS, 0)
        self._failed = False
        tests = [{k: t[k] for k in ("id", "sources", "signal", "launched", "blockExpected")} for t in _BY_ID[scenario_id]["tests"]]
        self._write({"v": 1, "event": "start", "run": self.id, "step": self._step, "scenario": scenario_id, "at": _now(),
                     "expectations": VERSION, "tests": tests})
        done = False
        try:
            fn()
            done = True
        finally:
            self._write({"v": 1, "event": "end", "run": self.id, "step": self._step, "at": _now(),
                         "result": "finished" if done and not self._failed else "failed", "observed": self._counts})
            self._counts = None

    def _write(self, entry):
        try:
            with _lock:
                with open(PATH, "a", encoding="utf-8") as f:
                    f.write(json.dumps(entry, separators=(",", ":")) + "\n")
                _trim()
        except (OSError, ValueError) as ex:  # the attack matters more than its record: said in the console, never a stop
            self._log(f"registro dei test non scritto ({type(ex).__name__})", f"test record not written ({type(ex).__name__})")


def _trim():
    """Keeps the newest whole runs. A new file and a rename: lab-01 reads the old one or the new one, never half."""
    with open(PATH, encoding="utf-8") as f:
        lines = f.read().splitlines()
    runs = {}
    for line in lines:
        try:
            run = json.loads(line)["run"]
        except (ValueError, KeyError, TypeError):
            run = None  # half a line left by a full disk: lab-01 counts it as rejected, and it goes with the oldest runs
        runs.setdefault(run if isinstance(run, str) else "", []).append(line)
    kept, count, size = [], 0, 0
    for run_lines in reversed(list(runs.values())):
        bytes_ = sum(len(line.encode()) + 1 for line in run_lines)
        if kept and (len(kept) >= MAX_RUNS or count + len(run_lines) > MAX_LINES or size + bytes_ > MAX_BYTES):
            break
        kept.append(run_lines)
        count += len(run_lines)
        size += bytes_
    if len(kept) == len(runs):
        return
    tmp = PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.writelines(line + "\n" for run_lines in reversed(kept) for line in run_lines)
    os.replace(tmp, PATH)
