"""The way out of the scanner and of the web-firewall tester (specification 010, research R3).

The two tools are not told the application's address: they are aimed at this forwarder, on the attacker's own loopback,
and it repeats each request through the trial's sender. So the count, the rate, the mark, the stop and the one host of a
trial hold for them as for a hand-written scenario, whatever their own options do.
"""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import sender as sending

# Headers that belong to one connection, or that the sender sets itself.
_DROPPED = frozenset({"host", "connection", "proxy-connection", "keep-alive", "transfer-encoding", "content-length", "te",
                      "upgrade", "accept-encoding"})
MAX_REQUEST_BODY = 64 * 1024
# The forwarder's own address on the loopback: the only one the tools' user may reach (trial.py).
ADDRESS = "127.0.0.77"
# The most of an answer's body that goes back to a tool: enough to tell a page from a refusal, never a file.
MAX_ANSWER_BODY = 4096


def _handler(trial_sender):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _answer(self, status, body=b"", headers=()):
            self.send_response(status)
            for name, value in headers:
                if name.lower() not in _DROPPED and name.lower() != "content-encoding":
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            self.close_connection = True

        def _forward(self):
            # A request for another address (a proxy's absolute address, or CONNECT) is not repeated: one host for a trial.
            if not self.path.startswith("/"):
                return self._answer(403, b"this forwarder reaches one application only")
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self._answer(400)
            if length < 0 or length > MAX_REQUEST_BODY:
                return self._answer(413)
            body = self.rfile.read(length) if length else None
            headers = {k: v for k, v in self.headers.items() if k.lower() not in _DROPPED}
            try:
                status, got, text = trial_sender.exchange(self.command, self.path, headers, body)
            except sending.Stopped as stopped:
                return self._answer(503, f"the trial is over: {stopped.reason}".encode())
            except ValueError:
                return self._answer(400)
            if status is None:
                return self._answer(502, b"the application did not answer")
            return self._answer(status, text[:MAX_ANSWER_BODY], got)

        do_GET = do_POST = do_HEAD = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _forward

        def do_CONNECT(self):
            self._answer(403, b"this forwarder reaches one application only")

    return Handler


class Forwarder:
    """Listens on its own address of the attacker's loopback, on a port the system chooses, for the time of one trial."""

    def __init__(self, trial_sender):
        self._server = ThreadingHTTPServer((ADDRESS, 0), _handler(trial_sender))
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._server.shutdown()
        self._server.server_close()
