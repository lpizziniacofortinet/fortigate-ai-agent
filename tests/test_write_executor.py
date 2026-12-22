"""Single guarded write path: proposal integrity and target consistency (#17, #22)."""

import ast
import dataclasses
from pathlib import Path
import unittest
from unittest.mock import patch

from core.context import InvestigationContext
from core.policy_engine import DeterministicPolicyEngine, PolicyViolationError, SUPPORTED_WRITE_ACTIONS
from core.schemas import AgentRole
from core.verification import PostChangeVerifier
from core.write_actions import WRITE_ACTIONS, build_registry, canonicalize
from core.write_executor import ProposalIntegrityError, WriteExecutor
from fortigate_client import FortiGateClient
from tools.registry import ToolCapability, ToolCatalog, ToolSpec
from write_authorization import WriteApprovalError, WriteAuthorizationController, compute_proposal_digest

VALID = {
    "toggle_interface": ("port1", {"interface_name": "port1", "status": "up"}),
    "reset_vpn_tunnel": ("hq", {"p1_name": "hq"}),
    "add_static_route": ("10.50.0.0/16", {"destination": "10.50.0.0/16", "gateway": "192.0.2.1", "interface": "port1"}),
    "toggle_firewall_policy": ("policy:5", {"policy_id": 5, "status": "disable"}),
    "apply_policy_hardening": ("policy:5", {"policy_id": 5}),
    "disconnect_ssl_vpn_user": ("jdoe", {"username": "jdoe"}),
    "quarantine_ip_address": ("198.51.100.9", {"ip_address": "198.51.100.9"}),
}


class ExecutorTestCase(unittest.TestCase):
    def setUp(self):
        self.client = FortiGateClient("", "", mock=True, enable_write_actions=True, backup_before_write=False)
        self.controller = WriteAuthorizationController(isatty_fn=lambda: False)
        self.context = InvestigationContext(self.client, auth_controller=self.controller)
        self.executor = WriteExecutor(self.context)
        self.sent = []
        for name in WRITE_ACTIONS:
            p = patch.object(
                self.client, name, side_effect=lambda *a, _n=name: self.sent.append((_n, a)) or {"status": "success"}
            )
            p.start()
            self.addCleanup(p.stop)


class TestTargetConsistency(ExecutorTestCase):
    def test_every_action_accepts_its_own_target_only(self):
        self.assertEqual(set(VALID), set(WRITE_ACTIONS))
        for action, (target, params) in VALID.items():
            with self.subTest(action=action):
                self.executor.propose(action, target, params)
                for wrong in ("other", "policy:6", "10.99.0.0/16", "198.51.100.10", "", None):
                    with self.assertRaises(PolicyViolationError):
                        self.executor.propose(action, wrong, params)

    def test_missing_and_unexpected_parameters_are_rejected(self):
        for action, (target, params) in VALID.items():
            key = WRITE_ACTIONS[action].target_param
            with self.subTest(action=action):
                with self.assertRaises(PolicyViolationError):
                    self.executor.propose(action, target, {k: v for k, v in params.items() if k != key})
                with self.assertRaises(PolicyViolationError):
                    self.executor.propose(action, target, {**params, "vdom": "other"})

    def test_equivalent_spellings_share_one_canonical_form(self):
        self.assertEqual(
            canonicalize("add_static_route", "10.50.0.0 255.255.0.0",
                         {"destination": "10.50.0.0/16", "gateway": "192.0.2.1", "interface": " port1 "}),
            ("10.50.0.0/16", {"destination": "10.50.0.0/16", "gateway": "192.0.2.1", "interface": "port1"}),
        )
        self.assertEqual(canonicalize("quarantine_ip_address", "2001:DB8::1", {"ip_address": "2001:db8:0::1"})[0], "2001:db8::1")

    def test_every_action_has_one_validator_verifier_and_client_method(self):
        self.assertEqual(set(WRITE_ACTIONS), SUPPORTED_WRITE_ACTIONS)
        self.assertEqual(set(WRITE_ACTIONS), set(DeterministicPolicyEngine._VALIDATORS))
        for action, (target, params) in VALID.items():
            self.assertTrue(hasattr(PostChangeVerifier, f"_verify_{action}"), action)
            self.sent.clear()
            WRITE_ACTIONS[action].execute(self.client, canonicalize(action, target, params)[1])
            self.assertEqual([name for name, _ in self.sent], [action])

    def test_duplicate_mapping_is_rejected(self):
        action = WRITE_ACTIONS["toggle_interface"]
        with self.assertRaises(ValueError):
            build_registry([action, action])


class TestProposalIntegrity(ExecutorTestCase):
    def propose(self, action="toggle_interface"):
        return self.executor.propose(action, *VALID[action])[0]

    def test_approved_proposal_runs_once(self):
        proposal = self.propose()
        token = self.controller.issue_approval(proposal)
        self.executor.execute(proposal, token, verify=False)
        with self.assertRaises(WriteApprovalError):
            self.executor.execute(proposal, token, verify=False)
        self.assertEqual(self.sent, [("toggle_interface", ("port1", "up"))])

    def test_nothing_is_sent_without_a_matching_approval(self):
        proposal = self.propose()
        other = self.controller.issue_approval(self.propose("toggle_firewall_policy"))
        for token in (None, other):
            with self.assertRaises(WriteApprovalError):
                self.executor.execute(proposal, token)
        self.assertEqual(self.sent, [])

    def test_tampered_proposals_are_rejected_even_with_approval(self):
        original = self.propose()
        token = self.controller.issue_approval(original)
        changed = {"interface_name": "port2", "status": "up"}
        mutated = dataclasses.replace(original, parameters=dict(original.parameters))
        mutated.parameters["interface_name"] = "port2"
        re_digested = dataclasses.replace(
            original, parameters=changed, digest=compute_proposal_digest("toggle_interface", "port1", "root", changed)
        )
        for name, proposal in {
            "parameters mutated in place": mutated,
            "target replaced": dataclasses.replace(original, target="port2"),
            "vdom replaced": dataclasses.replace(original, vdom="other"),
            "mismatch with a recomputed digest": re_digested,
        }.items():
            with self.subTest(name), self.assertRaises(ProposalIntegrityError):
                self.executor.execute(proposal, token)
        self.assertEqual(self.sent, [])

    def test_non_canonical_and_other_vdom_proposals_are_rejected(self):
        loose = self.controller.create_proposal("toggle_interface", "port1", "root", {"interface_name": "port1", "status": "UP"})
        foreign = self.controller.create_proposal("toggle_interface", "port1", "other", VALID["toggle_interface"][1])
        for proposal in (loose, foreign):
            with self.assertRaises(ProposalIntegrityError):
                self.executor.execute(proposal, self.controller.issue_approval(proposal))
        self.assertEqual(self.sent, [])


class TestNoBypass(unittest.TestCase):
    def test_no_role_can_bind_a_write_tool(self):
        context = InvestigationContext(FortiGateClient("", "", mock=True))
        for role in AgentRole:
            with self.assertRaises(PermissionError):
                ToolCatalog.default().bind_for_role(role, {ToolCapability.REMEDIATION_WRITE}, context)
        with self.assertRaises(PermissionError):
            ToolCatalog([ToolSpec("w", ToolCapability.HEALTH_READ, True, "", lambda c: lambda: None)])

    def test_only_the_action_registry_calls_client_write_methods(self):
        root = Path(__file__).resolve().parent.parent
        files = [f for d in (".", "core", "agents", "tools") for f in (root / d).glob("*.py")]
        self.assertGreater(len(files), 20)
        callers = {
            str(f.relative_to(root))
            for f in files
            for node in ast.walk(ast.parse(f.read_text(encoding="utf-8")))
            if isinstance(node, ast.Attribute) and node.attr in WRITE_ACTIONS
        }
        self.assertEqual(callers, {str(Path("core/write_actions.py"))})


if __name__ == "__main__":
    unittest.main()
