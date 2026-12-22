"""Every write tool passes the deterministic policy engine before approval is even requested."""

import unittest

import agent
from core.context import InvestigationContext
from core.policy_engine import PolicyViolationError
from fortigate_client import FortiGateClient
from tests.test_live_api_contract import FakeFortiGate, live_client, ok
from tools.remediation_tools import get_remediation_tool_specs
from write_authorization import WriteAuthorizationController

DENIED = [
    ("toggle_interface", ("mgmt", "down")),
    ("quarantine_ip_address", ("127.0.0.1", 3600)),
    ("quarantine_ip_address", ("198.51.100.9", 0)),
    ("add_static_route", ("not-a-subnet", "198.51.100.1", "port1")),
    ("toggle_firewall_policy", (-1, "disable")),
]


class TestPolicyGate(unittest.TestCase):
    def setUp(self):
        self.prompts = []
        self.approve_all = WriteAuthorizationController(
            interactive_confirm_fn=lambda p: self.prompts.append(p) or True, isatty_fn=lambda: True
        )
        original_client, original_controller = agent._client, agent.get_write_auth_controller()
        self.addCleanup(setattr, agent, "_client", original_client)
        self.addCleanup(agent.set_write_auth_controller, original_controller)
        agent.set_write_auth_controller(self.approve_all)

    def test_cli_tools_denied_even_with_operator_approval(self):
        agent._client = FortiGateClient("", "", mock=True, enable_write_actions=True, backup_before_write=False)
        for name, args in DENIED:
            with self.subTest(tool=name, args=args), self.assertRaises(PolicyViolationError):
                getattr(agent, name)(*args)
        self.assertEqual(self.prompts, [])
        self.assertEqual(agent.toggle_interface("port2", "up")["status"], "success")
        self.assertEqual(len(self.prompts), 1)

    def test_remediation_agent_tools_are_gated_too(self):
        client = FortiGateClient("", "", mock=True, enable_write_actions=True, backup_before_write=False)
        context = InvestigationContext(client, auth_controller=self.approve_all)
        tools = {spec.name: spec.builder(context) for spec in get_remediation_tool_specs()}
        for name, args in DENIED:
            with self.subTest(tool=name, args=args), self.assertRaises(PolicyViolationError):
                tools[name](*args)
        self.assertEqual(self.prompts, [])

    def test_live_write_reports_post_change_verification(self):
        FakeFortiGate({"/monitor/user/banned": ok([])}).install(self)
        agent._client = live_client()
        res = agent.quarantine_ip_address("198.51.100.9", 600)
        self.assertEqual(res["post_change_verification"]["evidence_payload"]["status"], "failed")


if __name__ == "__main__":
    unittest.main()
