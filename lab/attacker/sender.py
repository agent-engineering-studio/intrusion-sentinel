"""The one place a trial's requests leave from (specification 010).

A sender is made for one host and never sends to another. It counts and spaces every request, adds the mark, and stops
when a person asks, when the trial's limit is reached, or when the application starts to fail. The limits are
constants here: no setting of the console and no check set can raise them.
"""
import collections
import http.client
import re
import ssl
import threading
import time

Limits = collections.namedtuple("Limits", "per_second per_trial")
STAGING = Limits(per_second=10, per_trial=2000)
PRODUCTION = Limits(per_second=2, per_trial=300)

MARK_HEADER = "X-Intrusion-Sentinel-Trial"
USER_AGENT = "intrusion-sentinel-lab-trial"
# Answers that mean "stopped by a defence": they are results, never a reason to stop the trial.
REFUSED = frozenset({403, 406, 429})
# The most of an answer's body that is read: enough for a tool to judge it, never a download.
MAX_BODY = 256 * 1024

_TRIAL_ID = re.compile(r"^t-[0-9]{8}-[0-9]{4}$")
_HOST = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")


def limits_for(production, wanted=None):
    """The limits of a trial: the code's, or lower ones a check set asks for. Never higher."""
    top = PRODUCTION if production else STAGING
    if wanted is None:
        return top
    per_second, per_trial = wanted
    for value in (per_second, per_trial):
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError("a limit is a whole number, at least 1")
    return Limits(min(per_second, top.per_second), min(per_trial, top.per_trial))


class Stopped(Exception):
    """The trial ended before its scenario did. reason: person, limit, errors."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _transport(scheme, host, port, method, path, headers, body, timeout):
    if scheme == "https":
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        return response.status, response.getheaders(), response.read(MAX_BODY)
    finally:
        conn.close()


class Sender:
    def __init__(self, host, port, scheme, limits, trial, transport=_transport, clock=time.monotonic, sleep=time.sleep):
        host = str(host).lower()
        if not _HOST.match(host) or scheme not in ("http", "https") or not 0 < int(port) < 65536:
            raise ValueError("not a web address")
        if not _TRIAL_ID.match(trial):
            raise ValueError("not a trial id")
        if limits.per_second > STAGING.per_second or limits.per_trial > STAGING.per_trial:
            raise ValueError("over the limits of a trial")
        self.host, self.port, self.scheme, self.limits, self.trial = host, int(port), scheme, limits, trial
        self._transport, self._clock, self._sleep = transport, clock, sleep
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._next = None
        self._recent = collections.deque(maxlen=20)
        self._silent = 0
        self.sent = self.answered = self.refused = self.no_answer = self.errors = 0
        self.ended_by = None
        # Whether the first and the last request were stopped (refused, or never answered): how a trial knows that its
        # address was already banned when it began.
        self.first_stopped = self.last_stopped = None
        self._why = "person"

    def stop(self, reason="person"):
        """A person's stop, or the end of the permit: no request leaves after this."""
        if reason not in ("person", "permit"):
            raise ValueError("unknown reason to stop")
        if not self._stop.is_set():
            self._why = reason
        self._stop.set()

    def send(self, method, path, headers=None, body=None, host=None):
        """One request. Returns the status, or None when nothing answered. Raises Stopped when the trial is over."""
        return self.exchange(method, path, headers, body, host)[0]

    def exchange(self, method, path, headers=None, body=None, host=None):
        """One request, with the answer's headers and the start of its body: (status, headers, body), or (None, [], b"")."""
        if host is not None and str(host).lower() != self.host:
            raise ValueError("a trial sends to its own host only")
        if method not in ("GET", "POST", "HEAD", "OPTIONS"):  # nothing that asks a server to change or delete
            raise ValueError("unknown method")
        if not path.startswith("/") or "\r" in path or "\n" in path:
            raise ValueError("not a path")
        with self._lock:
            if self.ended_by:
                raise Stopped(self.ended_by)
            if self._stop.is_set():
                self._end(self._why)
            if self.sent >= self.limits.per_trial:
                self._end("limit")
            now = self._clock()
            if self._next is not None and now < self._next:
                self._sleep(self._next - now)
                now = self._next
            self._next = now + 1.0 / self.limits.per_second
            if self._stop.is_set():
                self._end(self._why)
            self.sent += 1
            sent = {k: v for k, v in (headers or {}).items() if k.lower() not in ("host", "user-agent", MARK_HEADER.lower())}
            sent["User-Agent"] = USER_AGENT
            sent[MARK_HEADER] = self.trial
            try:
                answer = self._transport(self.scheme, self.host, self.port, method, path, sent, body, 15)
            except (OSError, http.client.HTTPException):
                answer = None
            status, got, text = answer if isinstance(answer, tuple) else (answer, [], b"")
            self._count(status)
            return status, got, text

    def _count(self, status):
        failed = status is None or status >= 500
        self.last_stopped = status is None or status in REFUSED
        if self.first_stopped is None:
            self.first_stopped = self.last_stopped
        if status is None:
            self.no_answer += 1
            self._silent += 1
        else:
            self._silent = 0
            if status in REFUSED:
                self.refused += 1
            elif status >= 500:
                self.errors += 1
            else:
                self.answered += 1
        self._recent.append(failed)
        # The application is failing: three requests in a row with no answer, or more than half of the last twenty failed.
        if self._silent >= 3 or (len(self._recent) == self._recent.maxlen and sum(self._recent) > self._recent.maxlen // 2):
            self.ended_by = "errors"

    def _end(self, reason):
        self.ended_by = reason
        raise Stopped(reason)
