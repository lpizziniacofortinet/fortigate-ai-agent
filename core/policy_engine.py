"""Deterministic Policy Engine validating write proposals strictly outside the LLM (Issue #16 Phase 4)."""

import ipaddress
from dataclasses import dataclass, field, asdict
from typing import Any, Callable, Dict, List, Optional, Set

from core.write_actions import WRITE_ACTIONS, InvalidWriteRequest, canonicalize

SUPPORTED_WRITE_ACTIONS: Set[str] = set(WRITE_ACTIONS)

DEFAULT_PROTECTED_INTERFACES: Set[str] = {"mgmt", "mgmt1", "mgmt2", "ha", "ha1", "ha2", "lo", "loopback"}


@dataclass(frozen=True)
class PolicyDecision:
    """Deterministic allow/deny decision produced by DeterministicPolicyEngine."""
    allowed: bool
    reason: str
    risk: str = "high"
    violations: List[str] = field(default_factory=list)
    preconditions: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class PolicyViolationError(PermissionError):
    """Raised when a proposed remediation violates deterministic policy rules."""

    def __init__(self, decision: PolicyDecision):
        self.decision = decision
        super().__init__(f"Policy Engine denied write action: {decision.reason}")


class DeterministicPolicyEngine:
    """
    Deterministic validation layer guarding all FortiGate write operations.
    Validates device, VDOM allowlist, supported action, target syntax, protected objects,
    and parameter invariants independently of LLM reasoning.
    """

    def __init__(
        self,
        allowed_vdoms: Optional[Set[str]] = None,
        protected_interfaces: Optional[Set[str]] = None,
        allow_permanent_quarantine: bool = False,
    ):
        self.allowed_vdoms = {v.strip() for v in allowed_vdoms} if allowed_vdoms else None
        self.protected_interfaces = (
            {i.strip().lower() for i in protected_interfaces}
            if protected_interfaces is not None
            else set(DEFAULT_PROTECTED_INTERFACES)
        )
        self.allow_permanent_quarantine = allow_permanent_quarantine

    def evaluate(
        self,
        action: str,
        target: str,
        vdom: str,
        parameters: Dict[str, Any],
        device: str = "",
    ) -> PolicyDecision:
        violations: List[str] = []
        preconditions: List[str] = []
        risk = "high"

        if not vdom or not str(vdom).strip():
            violations.append("Target VDOM must be specified.")
        elif self.allowed_vdoms is not None and vdom.strip() not in self.allowed_vdoms:
            violations.append(f"VDOM '{vdom}' is not in the permitted VDOM allowlist.")

        # Rules below only ever see the canonical request, which is also what gets executed
        try:
            target, params = canonicalize(action, target, parameters)
        except InvalidWriteRequest as e:
            violations.extend(e.violations)
        else:
            risk = self._VALIDATORS[action](self, params, vdom, violations, preconditions)

        if violations:
            return PolicyDecision(
                allowed=False,
                reason="; ".join(violations),
                risk=risk,
                violations=violations,
                preconditions=preconditions,
            )

        return PolicyDecision(
            allowed=True,
            reason=f"Action '{action}' on '{target}' (device={device or 'target'}, vdom={vdom}) passed deterministic policy validation.",
            risk=risk,
            violations=[],
            preconditions=preconditions,
        )

    # Each validator appends violations/preconditions and returns the risk level.

    def _check_toggle_interface(self, p: Dict[str, Any], vdom: str, violations: List[str], preconditions: List[str]) -> str:
        intf, status = p["interface_name"], p["status"]
        if status not in ("up", "down"):
            violations.append("toggle_interface status must be 'up' or 'down'.")
        if any(ch in intf for ch in ("/", "\\", "..", "?", "#", "%")):
            violations.append(f"Illegal path characters in interface name '{intf}'.")
        if status == "down" and intf.lower() in self.protected_interfaces:
            violations.append(f"Refusing to bring down protected management/HA interface '{intf}'.")
        preconditions.append(f"Verify interface '{intf}' exists in VDOM '{vdom}'.")
        return "high"

    def _check_policy(self, p: Dict[str, Any], vdom: str, violations: List[str], preconditions: List[str]) -> str:
        pid = p["policy_id"]
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            violations.append(f"policy_id must be a positive integer (got {pid!r}).")
        if "status" in p and p["status"] not in ("enable", "disable"):
            violations.append("toggle_firewall_policy status must be 'enable' or 'disable'.")
        preconditions.append(f"Verify firewall policy ID {pid} exists in VDOM '{vdom}'.")
        return "high"

    def _check_add_static_route(self, p: Dict[str, Any], vdom: str, violations: List[str], preconditions: List[str]) -> str:
        risk = "high"
        try:
            if ipaddress.ip_network(p["destination"]).prefixlen == 0:
                risk = "critical"
        except ValueError:
            violations.append(f"Invalid destination CIDR/subnet '{p['destination']}'.")
        try:
            ipaddress.ip_address(p["gateway"])
        except ValueError:
            violations.append(f"Invalid next-hop gateway IP '{p['gateway']}'.")
        preconditions.append(
            f"Verify output interface '{p['interface']}' exists and route does not duplicate an active entry."
        )
        return risk

    def _check_quarantine(self, p: Dict[str, Any], vdom: str, violations: List[str], preconditions: List[str]) -> str:
        ip_str, dur = p["ip_address"], p["duration_seconds"]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj.is_loopback or ip_obj.is_unspecified:
                violations.append(f"Refusing to quarantine loopback/unspecified IP '{ip_str}'.")
        except ValueError:
            violations.append(f"Invalid IP address '{ip_str}'.")
        if isinstance(dur, bool) or not isinstance(dur, int) or dur < 0:
            violations.append("duration_seconds must be a non-negative integer.")
        elif dur == 0 and not self.allow_permanent_quarantine:
            violations.append("Permanent IP quarantine (duration_seconds=0) is disabled by policy.")
        preconditions.append(f"Confirm '{ip_str}' is not the active management workstation or FortiGate interface IP.")
        return "critical"

    def _check_reset_vpn_tunnel(self, p: Dict[str, Any], vdom: str, violations: List[str], preconditions: List[str]) -> str:
        preconditions.append(f"Confirm IPsec Phase 1 tunnel '{p['p1_name']}' is configured in VDOM '{vdom}'.")
        preconditions.append(
            f"Traffic through '{p['p1_name']}' stops while it renegotiates. Do NOT continue if you or this agent reach "
            "the FortiGate through this tunnel: access would be cut before it can be brought back up."
        )
        return "high"

    def _check_disconnect_ssl_vpn_user(
        self, p: Dict[str, Any], vdom: str, violations: List[str], preconditions: List[str]
    ) -> str:
        preconditions.append(f"Verify SSL-VPN user '{p['username']}' has an active session.")
        return "medium"

    _VALIDATORS: Dict[str, Callable[..., str]] = {
        "toggle_interface": _check_toggle_interface,
        "reset_vpn_tunnel": _check_reset_vpn_tunnel,
        "add_static_route": _check_add_static_route,
        "toggle_firewall_policy": _check_policy,
        "apply_policy_hardening": _check_policy,
        "disconnect_ssl_vpn_user": _check_disconnect_ssl_vpn_user,
        "quarantine_ip_address": _check_quarantine,
    }


if set(DeterministicPolicyEngine._VALIDATORS) != SUPPORTED_WRITE_ACTIONS:
    raise RuntimeError("Every write action needs exactly one policy validator.")
