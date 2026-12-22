"""
Canonical definition of every supported FortiGate write action.

This registry is the single source of truth for which parameters an action takes, which
object it targets and which FortiGateClient method performs it (Issues #17, #22, #4).
"""

from dataclasses import dataclass
import ipaddress
from typing import Any, Callable, Dict, List, Mapping, Tuple


class InvalidWriteRequest(ValueError):
    """The target and parameters do not identify exactly one well-formed write."""

    def __init__(self, violations: List[str]):
        self.violations = list(violations)
        super().__init__("; ".join(self.violations))


def _text(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("must be a non-empty string")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("contains control characters")
    return value.strip()


def _optional_text(value: Any) -> str:
    return "" if value in (None, "") else _text(value)


def _lower(value: Any) -> str:
    return _text(value).lower()


def _ip(value: Any) -> str:
    """Canonical IP form. Unparseable text is kept so the policy engine can report it."""
    text = _text(value)
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text


def _cidr(value: Any) -> str:
    text = _text(value)
    try:
        return str(ipaddress.ip_network("/".join(text.split()), strict=False))
    except ValueError:
        return text


def _unchanged(value: Any) -> Any:
    return value


def _policy_target(value: Any) -> str:
    return f"policy:{value}"


@dataclass(frozen=True)
class WriteAction:
    name: str
    target_param: str
    required: Mapping[str, Callable[[Any], Any]]
    execute: Callable[[Any, Mapping[str, Any]], Dict[str, Any]]
    optional: Mapping[str, Tuple[Callable[[Any], Any], Any]]
    format_target: Callable[[Any], str] = str
    # Repeating the request leaves the same end state. Informational: no write is ever repeated
    # automatically after an ambiguous failure, whatever this says.
    idempotent: bool = True
    # The desired state can be read back, so reading it settles an ambiguous outcome.
    # False when the same state may simply have existed before the request.
    state_proves_outcome: bool = True


def build_registry(actions: List[WriteAction]) -> Dict[str, WriteAction]:
    registry: Dict[str, WriteAction] = {}
    for action in actions:
        if action.name in registry:
            raise ValueError(f"Duplicate write action mapping: '{action.name}'")
        if action.target_param not in action.required:
            raise ValueError(f"Write action '{action.name}' must require its target parameter '{action.target_param}'")
        registry[action.name] = action
    return registry


WRITE_ACTIONS: Dict[str, WriteAction] = build_registry([
    WriteAction(
        name="toggle_interface",
        target_param="interface_name",
        required={"interface_name": _text, "status": _lower},
        optional={},
        execute=lambda c, p: c.toggle_interface(p["interface_name"], p["status"]),
    ),
    WriteAction(
        name="reset_vpn_tunnel",
        target_param="p1_name",
        required={"p1_name": _text},
        optional={"expected_selectors": (_unchanged, None)},
        execute=lambda c, p: c.reset_vpn_tunnel(p["p1_name"]),
        idempotent=False,
        state_proves_outcome=False,
    ),
    WriteAction(
        name="add_static_route",
        target_param="destination",
        required={"destination": _cidr, "gateway": _ip, "interface": _text},
        optional={},
        execute=lambda c, p: c.add_static_route(p["destination"], p["gateway"], p["interface"]),
        idempotent=False,
    ),
    WriteAction(
        name="toggle_firewall_policy",
        target_param="policy_id",
        required={"policy_id": _unchanged, "status": _lower},
        optional={},
        format_target=_policy_target,
        execute=lambda c, p: c.toggle_firewall_policy(p["policy_id"], p["status"]),
    ),
    WriteAction(
        name="apply_policy_hardening",
        target_param="policy_id",
        required={"policy_id": _unchanged},
        optional={},
        format_target=_policy_target,
        execute=lambda c, p: c.apply_policy_hardening(p["policy_id"]),
    ),
    WriteAction(
        name="disconnect_ssl_vpn_user",
        target_param="username",
        required={"username": _text},
        optional={},
        execute=lambda c, p: c.disconnect_ssl_vpn_user(p["username"]),
    ),
    WriteAction(
        name="quarantine_ip_address",
        target_param="ip_address",
        required={"ip_address": _ip},
        optional={"duration_seconds": (_unchanged, 3600), "reason": (_optional_text, "")},
        execute=lambda c, p: c.quarantine_ip_address(p["ip_address"], p["duration_seconds"], p["reason"]),
        idempotent=False,
    ),
])


def canonicalize(action: str, target: Any, parameters: Any) -> Tuple[str, Dict[str, Any]]:
    """
    Returns the canonical (target, parameters) of a write request.

    Raises InvalidWriteRequest for an unknown action, missing or unexpected parameters, or a
    target that is not the object named in the parameters. Whether the values are *allowed*
    is decided separately by DeterministicPolicyEngine.
    """
    spec = WRITE_ACTIONS.get(action)
    if spec is None:
        raise InvalidWriteRequest([f"Unsupported write action '{action}'."])
    if not isinstance(parameters, Mapping):
        raise InvalidWriteRequest([f"{action} parameters must be an object."])

    violations = [f"{action} requires parameter '{k}'." for k in spec.required if k not in parameters]
    violations += [
        f"{action} does not accept parameter '{k}'."
        for k in parameters if k not in spec.required and k not in spec.optional
    ]
    canonical: Dict[str, Any] = {}
    for key, normalize in spec.required.items():
        if key in parameters:
            try:
                canonical[key] = normalize(parameters[key])
            except ValueError as e:
                violations.append(f"{action} parameter '{key}' {e}.")
    for key, (normalize, default) in spec.optional.items():
        try:
            value = normalize(parameters[key]) if key in parameters else default
        except ValueError as e:
            violations.append(f"{action} parameter '{key}' {e}.")
            continue
        if value is not None:
            canonical[key] = value

    if spec.target_param in canonical:
        expected = spec.format_target(canonical[spec.target_param])
        try:
            # A target is compared in the same canonical form as the parameter it must match
            given = _text(target) if spec.format_target is _policy_target else str(spec.required[spec.target_param](target))
        except ValueError as e:
            violations.append(f"Target object identifier {e}.")
        else:
            if given != expected:
                violations.append(
                    f"Target '{given}' does not match parameter '{spec.target_param}' ('{expected}')."
                )
    if violations:
        raise InvalidWriteRequest(violations)
    return expected, canonical
