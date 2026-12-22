"""
Tools available to the RemediationAgent's model: take a backup, and *propose* a change.

There is deliberately no tool here that writes to a FortiGate. An operator approves a proposal
and core.write_executor.WriteExecutor runs it, both outside the model's reach (Issue #17).
"""

from typing import Any, Callable, Dict, List

from agent import wrap_untrusted_tool_output
from core.context import InvestigationContext
from core.policy_engine import PolicyViolationError
from core.write_actions import WRITE_ACTIONS
from core.write_executor import WriteExecutor
from tools.registry import ToolCapability, ToolSpec


def _build_backup_configuration(context: InvestigationContext) -> Callable[..., Dict[str, Any]]:
    def backup_configuration(destination_dir: str = ".backups") -> Dict[str, Any]:
        """Take a verified configuration backup snapshot of the FortiGate."""
        raw = context.fg_client.backup_configuration(destination_dir=destination_dir)
        return wrap_untrusted_tool_output("backup_configuration", raw)

    return backup_configuration


def _build_propose_change(context: InvestigationContext) -> Callable[..., Dict[str, Any]]:
    def propose_change(action: str, target: str, parameters: Dict[str, Any]) -> Dict[str, Any]:
        # The docstring is the model's tool description
        try:
            proposal, _ = WriteExecutor(context).propose(action, target, parameters)
        except PolicyViolationError as e:
            return {"status": "denied", "executed": False, "violations": e.decision.violations}
        context.proposals[proposal.proposal_id] = proposal
        return {
            "status": "awaiting_operator_approval",
            "executed": False,
            "proposal_id": proposal.proposal_id,
            "action": proposal.action,
            "target": proposal.target,
            "vdom": proposal.vdom,
            "parameters": dict(proposal.parameters),
            "risk": proposal.risk,
        }

    signatures = "\n".join(
        f"- {spec.name}: {', '.join([*spec.required, *(f'{k} (optional)' for k in spec.optional)])}; "
        f"target = {'policy:<policy_id>' if spec.target_param == 'policy_id' else spec.target_param}"
        for spec in WRITE_ACTIONS.values()
    )
    propose_change.__doc__ = (
        "Submit a FortiGate change for operator approval. This does NOT change the firewall.\n\n"
        "`target` must name the same object as `parameters`. Actions and their parameters:\n" + signatures
    )
    return propose_change


def get_remediation_tool_specs() -> List[ToolSpec]:
    return [
        ToolSpec(
            name="backup_configuration",
            capability=ToolCapability.BACKUP_READ,
            is_write=False,
            description="Create a verified FortiGate configuration snapshot backup.",
            builder=_build_backup_configuration,
        ),
        ToolSpec(
            name="propose_change",
            capability=ToolCapability.CHANGE_PROPOSE,
            is_write=False,
            description="Submit a structured change proposal for operator approval. Executes nothing.",
            builder=_build_propose_change,
        ),
    ]
