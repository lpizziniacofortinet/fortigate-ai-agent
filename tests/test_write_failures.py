"""Writes are never repeated once FortiOS may have processed them (#4). Uses a real local HTTP server."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import socket
import struct
import threading
import unittest
from unittest.mock import patch

import requests

from core.context import InvestigationContext
from core.write_executor import WriteExecutor, WriteOutcome
import fortigate_client
from fortigate_client import FortiGateClient, WriteOutcomeUnknownError
from write_authorization import WriteAuthorizationController


class FlakyFortiGate:
    """Holds one interface's admin status. `script` lists how to answer each write, in order."""

    def __init__(self, script, applies=True):
        self.script, self.applies = list(script), applies
        self.status, self.writes = "up", 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, code, body):
                data = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                self.reply(200, {"status": "success", "results": [{"name": "port1", "vdom": "root", "status": outer.status}]})

            def do_PUT(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.writes += 1
                how = outer.script.pop(0)
                if how not in (429, 403) and outer.applies:
                    outer.status = body["status"]
                if how == "timeout":
                    threading.Event().wait(0.6)  # time.sleep is patched
                elif how == "reset":
                    self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    self.connection.close()
                    self.close_connection = True
                elif how == "garbage":
                    self.reply(200, b"<html>")
                else:
                    self.reply(how, {"status": "success" if how == 200 else "error"})

        class Server(HTTPServer):
            def handle_error(self, request, client_address):
                pass  # clients disconnecting is the point of these tests

        self.server = Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class TestWriteFailures(unittest.TestCase):
    def setUp(self):
        real_put = requests.put
        for p in (
            patch.object(fortigate_client.time, "sleep"),
            patch.object(requests, "put", lambda *a, **k: real_put(*a, **{**k, "timeout": 0.3})),
        ):
            p.start()
            self.addCleanup(p.stop)

    def device(self, *script, applies=True):
        fgt = FlakyFortiGate(script, applies)
        self.addCleanup(fgt.close)
        return fgt, FortiGateClient(
            "127.0.0.1", "tok", port=fgt.port, use_ssl=False, enable_write_actions=True, backup_before_write=False
        )

    def run_guarded(self, client):
        context = InvestigationContext(client, auth_controller=WriteAuthorizationController(isatty_fn=lambda: False))
        executor = WriteExecutor(context)
        proposal, _ = executor.propose("toggle_interface", "port1", {"interface_name": "port1", "status": "down"})
        return executor.execute(proposal, context.auth_controller.issue_approval(proposal))

    def test_ambiguous_failures_are_sent_once_and_reported_unknown(self):
        for how in ("timeout", "reset", "garbage", 500, 503):
            with self.subTest(how=how):
                fgt, client = self.device(how)
                with self.assertRaises(WriteOutcomeUnknownError) as ctx:
                    client.toggle_interface("port1", "down")
                self.assertEqual(fgt.writes, 1)
                if how == "timeout":
                    self.assertIsInstance(ctx.exception.__cause__, requests.exceptions.ReadTimeout)

    def test_read_back_settles_a_write_that_was_applied(self):
        for how in ("timeout", "reset", 500):
            with self.subTest(how=how):
                fgt, client = self.device(how)
                self.assertEqual(self.run_guarded(client).outcome, WriteOutcome.APPLIED)
                self.assertEqual(fgt.writes, 1)

    def test_unconfirmed_write_stays_unknown_and_is_not_retried(self):
        fgt, client = self.device("timeout", applies=False)
        result = self.run_guarded(client)
        self.assertEqual((result.outcome, result.verification.status.value), (WriteOutcome.UNKNOWN, "failed"))
        self.assertEqual(fgt.writes, 1)

    def test_rate_limit_is_retried_with_a_bound(self):
        fgt, client = self.device(429, 429, 200)
        self.assertEqual(client.toggle_interface("port1", "down")["status"], "success")
        self.assertEqual(fgt.writes, 3)
        fgt, client = self.device(429, 429, 429, 200)
        with self.assertRaises(ConnectionError) as ctx:
            client.toggle_interface("port1", "down")
        self.assertNotIsInstance(ctx.exception, WriteOutcomeUnknownError)
        self.assertEqual(fgt.writes, 3)

    def test_definite_failures_are_not_reported_as_unknown(self):
        fgt, client = self.device(403)
        with self.assertRaises(ConnectionError) as rejected:
            client.toggle_interface("port1", "down")
        self.assertEqual(fgt.writes, 1)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            client.base_url = f"http://127.0.0.1:{s.getsockname()[1]}/api/v2"
            with self.assertRaises(ConnectionError) as refused:
                client.toggle_interface("port1", "down")
        for ctx in (rejected, refused):
            self.assertNotIsInstance(ctx.exception, WriteOutcomeUnknownError)

    def test_vpn_reset_is_not_proven_by_a_tunnel_that_is_up(self):
        client = FortiGateClient("", "", mock=True, enable_write_actions=True, backup_before_write=False)
        context = InvestigationContext(client, auth_controller=WriteAuthorizationController(isatty_fn=lambda: False))
        executor = WriteExecutor(context)
        proposal, _ = executor.propose("reset_vpn_tunnel", "AWS-Transit", {"p1_name": "AWS-Transit"})
        with patch.object(client, "reset_vpn_tunnel", side_effect=WriteOutcomeUnknownError("timeout")):
            result = executor.execute(proposal, context.auth_controller.issue_approval(proposal))
        self.assertEqual((result.verification.status.value, result.outcome), ("verified", WriteOutcome.UNKNOWN))


if __name__ == "__main__":
    unittest.main()
