"""reset_vpn_tunnel must renegotiate the tunnel, and must not leave more of it down than necessary."""

import unittest
from unittest.mock import patch

from core.context import InvestigationContext
from core.write_executor import WriteExecutor, WriteOutcome
import fortigate_client
from fortigate_client import FortiGateClient, WriteOutcomeUnknownError
from write_authorization import WriteAuthorizationController


class FakeVpn:
    """Tracks selector state. `faults` maps (action, selector) to the exception to raise."""

    def __init__(self, test, selectors, faults=None, peer_answers=True):
        self.state, self.faults, self.peer_answers, self.posts = dict(selectors), faults or {}, peer_answers, []
        serials = {name: i for i, name in enumerate(self.state, start=3)}

        def get(_self, path, params=None):
            if path == "/monitor/vpn/ssl":
                return {"status": "success", "results": []}
            return {"status": "success", "results": [
                {"name": "hq", "proxyid": [{"p2name": n, "p2serial": serials[n], "status": s} for n, s in self.state.items()]},
                {"name": "hq-backup", "proxyid": [{"p2name": "other", "p2serial": 99, "status": "up"}]},
            ]}

        def post(_self, path, json_data, params=None):
            action, name = path.rsplit("_", 1)[1], json_data["p2name"]
            self.posts.append((action, name))
            test.assertEqual(json_data, {"p1name": "hq", "p2name": name, "p2serial": serials[name]})
            fault = self.faults.get((action, name))
            if not isinstance(fault, ConnectionError) or isinstance(fault, WriteOutcomeUnknownError):
                if action == "down" or self.peer_answers:
                    self.state[name] = action
            if fault:
                raise fault
            return {"status": "success"}

        for p in (patch.object(FortiGateClient, "_get", get), patch.object(FortiGateClient, "_post", post),
                  patch.object(fortigate_client.time, "sleep")):
            p.start()
            test.addCleanup(p.stop)
        self.client = FortiGateClient("192.0.2.1", "tok", enable_write_actions=True, backup_before_write=False)


REJECTED = ConnectionError("HTTP 403")
NO_ANSWER = WriteOutcomeUnknownError("timeout")


class TestVpnReset(unittest.TestCase):
    def test_each_selector_is_cycled_one_at_a_time(self):
        vpn = FakeVpn(self, {"lan": "up", "dmz": "up"})
        res = vpn.client.reset_vpn_tunnel("hq")
        self.assertEqual((res["status"], res["renegotiated"]), ("success", True))
        self.assertEqual(vpn.posts, [("down", "lan"), ("up", "lan"), ("down", "dmz"), ("up", "dmz")])

    def test_a_down_selector_is_only_brought_up(self):
        vpn = FakeVpn(self, {"lan": "down"})
        self.assertEqual(vpn.client.reset_vpn_tunnel("hq")["status"], "success")
        self.assertEqual(vpn.posts, [("up", "lan")])

    def test_unknown_tunnel_is_never_guessed(self):
        vpn = FakeVpn(self, {"lan": "up"})
        for name in ("HQ", "h", "missing"):
            self.assertEqual(vpn.client.reset_vpn_tunnel(name)["status"], "not_found")
        self.assertEqual(vpn.posts, [])

    def test_failure_to_come_back_up_stops_and_warns(self):
        for fault, status in ((REJECTED, "partial"), (NO_ANSWER, "unknown")):
            with self.subTest(status=status):
                vpn = FakeVpn(self, {"lan": "up", "dmz": "up"}, {("up", "lan"): fault})
                res = vpn.client.reset_vpn_tunnel("hq")
                self.assertEqual(res["status"], status)
                self.assertIn("WARNING: lan may still be DOWN", res["message"])
                self.assertIn('diagnose vpn tunnel up "lan" "hq" 3', res["message"])
                self.assertEqual(vpn.state["dmz"], "up")
                self.assertEqual(vpn.posts, [("down", "lan"), ("up", "lan")])

    def test_up_is_sent_even_when_the_down_request_got_no_answer(self):
        vpn = FakeVpn(self, {"lan": "up"}, {("down", "lan"): NO_ANSWER})
        res = vpn.client.reset_vpn_tunnel("hq")
        self.assertEqual((res["status"], vpn.state["lan"]), ("unknown", "up"))
        self.assertNotIn("WARNING", res["message"])

    def test_rejected_down_is_not_a_reset(self):
        vpn = FakeVpn(self, {"lan": "up"}, {("down", "lan"): REJECTED})
        self.assertEqual(vpn.client.reset_vpn_tunnel("hq")["status"], "error")
        self.assertEqual(vpn.state["lan"], "up")

    def run_guarded(self, vpn):
        context = InvestigationContext(vpn.client, auth_controller=WriteAuthorizationController(isatty_fn=lambda: False))
        executor = WriteExecutor(context)
        proposal, decision = executor.propose("reset_vpn_tunnel", "hq", {"p1_name": "hq"})
        self.assertIn("Do NOT continue", str(proposal.current_state))
        return executor.execute(proposal, context.auth_controller.issue_approval(proposal))

    def test_live_response_without_phase1_field_can_be_verified(self):
        result = self.run_guarded(FakeVpn(self, {"lan": "up", "dmz": "up"}))
        self.assertEqual((result.outcome, result.verification.status.value), (WriteOutcome.APPLIED, "verified"))

    def test_silent_peer_is_reported_as_not_up(self):
        vpn = FakeVpn(self, {"lan": "up"}, peer_answers=False)
        result = self.run_guarded(vpn)
        self.assertFalse(result.response["renegotiated"])
        self.assertEqual(result.verification.status.value, "failed")


if __name__ == "__main__":
    unittest.main()
