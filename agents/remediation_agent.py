"""Write-gated Remediation Agent with Deterministic Policy Engine, approval enforcement, and post-change verification (Issue #16 Phase 4)."""

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, Optional, Tuple

from core.agent_base import BaseAgent
from core.context import InvestigationContext
from core.llm_provider import BaseLLMProvider, ModelConfig, ModelRegistry
from core.policy_engine import DeterministicPolicyEngine, PolicyDecision
from core.schemas import AgentRole, utc_now_iso
from core.verification import PostChangeVerifier
from core.write_executor import WriteExecutor, WriteOutcome
from tools.registry import ToolCapability, ToolCatalog
from write_authorization import ApprovalToken, ChangeProposal


@dataclass
class RemediationExecutionRecord:
    """Auditable end-to-end record of a proposed and executed FortiGate remediation."""
    correlation_id: str
    proposal: Dict[str, Any]
    policy_decision: Dict[str, Any]
    approved_by: Optional[str] = None
    approval_token_id: Optional[str] = None
    executed: bool = False
    # WriteOutcome: applied, not_applied, incomplete or unknown
    outcome: Optional[str] = None
    dry_run: bool = False
    execution_result: Dict[str, Any] = field(default_factory=dict)
    post_change_status: Optional[str] = None
    post_change_verified: Optional[bool] = None
    post_change_evidence: Dict[str, Any] = field(default_factory=dict)
    rollback_guidance: str = ""
    timestamp: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class RemediationAgent(BaseAgent):
    """
    Gated Remediation Agent (gemini-4-carbon by default).
    - Translates approved findings into immutable ChangeProposals.
    - Enforces DeterministicPolicyEngine validation before authorization.
    - Enforces WriteAuthorizationController (exact proposal-bound single-use approval).
    - Relies on FortiGateClient's fail-closed pre-change backup before writes.
    - Performs read-after-write post-change verification and records a full audit trail.
    """

    role = AgentRole.REMEDIATION
    name = "RemediationAgent"
    allowed_capabilities = {ToolCapability.BACKUP_READ, ToolCapability.CHANGE_PROPOSE}

    def __init__(
        self,
        provider: BaseLLMProvider,
        policy_engine: Optional[DeterministicPolicyEngine] = None,
        verifier: Optional[PostChangeVerifier] = None,
        model_config: Optional[ModelConfig] = None,
        model_registry: Optional[ModelRegistry] = None,
        tool_catalog: Optional[ToolCatalog] = None,
    ):
        super().__init__(
            provider=provider,
            model_config=model_config,
            model_registry=model_registry,
            tool_catalog=tool_catalog,
        )
        self.policy_engine = policy_engine or DeterministicPolicyEngine()
        self.verifier = verifier or PostChangeVerifier()

    def build_system_instruction(self, context: InvestigationContext) -> str:
        return (
            f"You are the FortiGate Remediation Specialist Agent for device '{context.device}' "
            f"(VDOM: '{context.vdom}', correlation_id: '{context.correlation_id}').\n"
            "You translate verified, evidence-backed findings into precise, minimal change proposals "
            "including rollback steps and post-change verification checks. "
            "Use `propose_change` to submit them. You cannot execute or approve a change; an operator does that. "
            "All writes are guarded externally by DeterministicPolicyEngine, WriteAuthorizationController, "
            "and fail-closed pre-change backups."
        )

    @staticmethod
    def _build_rollback_guidance(action: str, target: str, parameters: Dict[str, Any]) -> str:
        if action == "toggle_interface":
            prev = "down" if str(parameters.get("status", "")).lower() == "up" else "up"
            return f"Restore interface '{target}' to '{prev}' via toggle_interface('{target}', '{prev}') or restore pre-change .conf backup."
        if action == "toggle_firewall_policy":
            prev = "disable" if str(parameters.get("status", "")).lower() == "enable" else "enable"
            return f"Revert policy {parameters.get('policy_id')} to '{prev}' or restore pre-change .conf backup."
        return "Restore the verified pre-change .conf backup snapshot created prior to execution."

    def prepare_proposal(
        self,
        action: str,
        target: str,
        parameters: Dict[str, Any],
        context: InvestigationContext,
        current_state: Optional[Dict[str, Any]] = None,
        proposed_state: Optional[Dict[str, Any]] = None,
    ) -> Tuple[ChangeProposal, PolicyDecision]:
        """
        Validates a candidate remediation through DeterministicPolicyEngine and creates
        an immutable ChangeProposal bound to action, target, VDOM, and exact parameters.
        """
        return self._executor(context).propose(action, target, parameters, current_state, proposed_state)

    def _executor(self, context: InvestigationContext) -> WriteExecutor:
        return WriteExecutor(context, policy_engine=self.policy_engine, verifier=self.verifier)

    def execute_proposal(
        self,
        proposal: ChangeProposal,
        context: InvestigationContext,
        approval_token: Optional[ApprovalToken] = None,
        verify_post_change: bool = True,
    ) -> RemediationExecutionRecord:
        """
        Executes a validated, explicitly approved ChangeProposal with fail-closed backup
        and action-specific tri-state post-change verification.
        """
        result = self._executor(context).execute(proposal, approval_token=approval_token, verify=verify_post_change)
        verification = result.verification

        return RemediationExecutionRecord(
            correlation_id=context.correlation_id,
            proposal=proposal.to_dict(),
            policy_decision=result.decision.to_dict(),
            approved_by=result.approval.approved_by,
            approval_token_id=result.approval.token_id,
            executed=result.outcome in (WriteOutcome.APPLIED, WriteOutcome.INCOMPLETE),
            outcome=result.outcome,
            dry_run=result.dry_run,
            execution_result=result.response,
            post_change_status=verification.status.value if verification else None,
            post_change_verified=verification.verified if verification else None,
            post_change_evidence=verification.to_dict() if verification else {},
            rollback_guidance=self._build_rollback_guidance(proposal.action, proposal.target, proposal.parameters),
        )
