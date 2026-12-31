import http.client
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import forwarder  # noqa: E402
import sender  # noqa: E402


class App:
    def __init__(self, status=200):
        self.status, self.calls = status, []

    def transport(self, scheme, host, port, method, path, headers, body, timeout):
        self.calls.append((host, method, path, dict(headers), body))
        return self.status, [("Content-Type", "text/plain"), ("Transfer-Encoding", "chunked")], b"hello"


def ask(port, method="GET", target="/", headers=None):
    conn = http.client.HTTPConnection(forwarder.ADDRESS, port, timeout=5)
    try:
        conn.request(method, target, headers=headers or {})
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


class ForwarderTests(unittest.TestCase):
    def make(self, app, limits=sender.STAGING):
        return sender.Sender("app.example.test", 443, "https", limits, "t-20261230-0001", app.transport, sleep=lambda s: None)

    def test_a_tools_request_leaves_through_the_sender_with_the_mark(self):
        app = App()
        with forwarder.Forwarder(self.make(app)) as f:
            self.assertEqual((200, b"hello"), ask(f.port, target="/a?b=1", headers={"Host": "elsewhere.example.test"}))
        host, method, path, headers, _ = app.calls[0]
        self.assertEqual(("app.example.test", "GET", "/a?b=1"), (host, method, path))
        self.assertEqual("t-20261230-0001", headers[sender.MARK_HEADER])
        self.assertNotIn("Host", headers)

    def test_the_limit_of_the_trial_holds_for_a_tool(self):
        app = App()
        with forwarder.Forwarder(self.make(app, sender.Limits(10, 2))) as f:
            codes = [ask(f.port)[0] for _ in range(4)]
        self.assertEqual([200, 200, 503, 503], codes)
        self.assertEqual(2, len(app.calls))

    def test_a_refusal_of_the_defence_is_passed_back_as_it_is(self):
        app = App(403)
        with forwarder.Forwarder(self.make(app)) as f:
            self.assertEqual(403, ask(f.port)[0])

    def test_it_is_not_a_proxy_to_another_address(self):
        app = App()
        with forwarder.Forwarder(self.make(app)) as f:
            self.assertEqual(403, ask(f.port, "GET", "http://other.example.test/")[0])
            self.assertEqual(403, ask(f.port, "CONNECT", "other.example.test:443")[0])
        self.assertEqual([], app.calls)


if __name__ == "__main__":
    unittest.main()
