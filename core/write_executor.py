"""
The only path that changes a FortiGate (Issues #17, #22, #4).

propose():  canonicalize -> policy engine -> immutable ChangeProposal
execute():  integrity check -> policy engine -> write enablement -> operator approval
            -> pre-change backup and write (FortiGateClient) -> read-back verification
"""

from dataclasses import dataclass, field
import logging
from typing import Any, Dict, Optional, Tuple

from core.context import InvestigationContext
from core.policy_engine import DeterministicPolicyEngine, PolicyDecision, PolicyViolationError
from core.verification import PostChangeVerifier, VerificationResult, VerificationStatus
from core.write_actions import WRITE_ACTIONS, InvalidWriteRequest, canonicalize
from fortigate_client import WriteOutcomeUnknownError
from write_authorization import ApprovalToken, ChangeProposal, compute_proposal_digest

logger = logging.getLogger("FortiGateCore.WriteExecutor")


class ProposalIntegrityError(PermissionError):
    """The proposal is not the canonical, unmodified proposal that was created for approval."""


class WriteOutcome:
    """What is known about a write after it was attempted."""
    APPLIED = "applied"          # FortiOS accepted it, or the requested state was read back
    NOT_APPLIED = "not_applied"  # nothing changed: dry run, rejected, or nothing to change
    INCOMPLETE = "incomplete"    # FortiOS processed only part of it
    UNKNOWN = "unknown"          # the request may or may not have taken effect


@dataclass(frozen=True)
class WriteResult:
    proposal: ChangeProposal
    decision: PolicyDecision
    approval: ApprovalToken
    outcome: str
    response: Dict[str, Any] = field(default_factory=dict)
    verification: Optional[VerificationResult] = None

    @property
    def dry_run(self) -> bool:
        return self.response.get("status") == "dry_run"


class WriteExecutor:
    """Deterministic executor. It is never exposed to a model as a tool."""

    def __init__(
        self,
        context: InvestigationContext,
        policy_engine: Optional[DeterministicPolicyEngine] = None,
        verifier: Optional[PostChangeVerifier] = None,
    ):
        self.context = context
        self.policy_engine = policy_engine or DeterministicPolicyEngine()
        self.verifier = verifier or PostChangeVerifier()

    def _evaluate(self, action: str, target: Any, vdom: str, parameters: Any) -> PolicyDecision:
        decision = self.policy_engine.evaluate(
            action=action, target=target, vdom=vdom, parameters=parameters, device=self.context.device
        )
        if not decision.allowed:
            self.context.record_trace(
                "policy_denied", {"action": action, "target": str(target), "violations": decision.violations}
            )
            raise PolicyViolationError(decision)
        return decision

    def propose(
        self,
        action: str,
        target: Any,
        parameters: Dict[str, Any],
        current_state: Optional[Dict[str, Any]] = None,
        proposed_state: Optional[Dict[str, Any]] = None,
    ) -> Tuple[ChangeProposal, PolicyDecision]:
        """Validates a request and returns the canonical proposal an operator can approve. Changes nothing."""
        decision = self._evaluate(action, target, self.context.vdom, parameters)
        canonical_target, canonical_params = canonicalize(action, target, parameters)
        proposal = self.context.auth_controller.create_proposal(
            action=action,
            target=canonical_target,
            vdom=self.context.vdom,
            parameters=canonical_params,
            current_state=current_state or {"not_read": True, "preconditions": decision.preconditions},
            proposed_state=proposed_state or canonical_params,
            risk=decision.risk,
        )
        self.context.record_trace(
            "proposal_created",
            {"proposal_id": proposal.proposal_id, "action": action, "target": canonical_target, "risk": decision.risk},
        )
        return proposal, decision

    def _check_integrity(self, proposal: ChangeProposal) -> Dict[str, Any]:
        """Returns a private copy of the validated parameters; only this copy is ever executed."""
        digest = compute_proposal_digest(proposal.action, proposal.target, proposal.vdom, proposal.parameters)
        if digest != proposal.digest:
            raise ProposalIntegrityError("Proposal content does not match its digest: it was modified after creation.")
        if proposal.vdom != self.context.fg_client.vdom:
            raise ProposalIntegrityError(
                f"Proposal is for VDOM '{proposal.vdom}' but the client is connected to '{self.context.fg_client.vdom}'."
            )
        try:
            canonical = canonicalize(proposal.action, proposal.target, proposal.parameters)
        except InvalidWriteRequest as e:
            raise ProposalIntegrityError(f"Proposal is not a valid write request: {e}") from e
        if canonical != (proposal.target, proposal.parameters):
            raise ProposalIntegrityError("Proposal is not in canonical form, so what was approved is ambiguous.")
        return canonical[1]

    def require_writes_enabled(self) -> None:
        if not self.context.fg_client.enable_write_actions:
            raise PermissionError(
                "Write/Mitigation actions are currently disabled. Set ENABLE_WRITE_ACTIONS=True in .env "
                "or use the --enable-write CLI flag, and ensure your API key has write permissions."
            )

    def execute(
        self,
        proposal: ChangeProposal,
        approval_token: Optional[ApprovalToken] = None,
        verify: bool = True,
    ) -> WriteResult:
        """
        Executes one approved proposal at most once.

        If the connection fails after the request may have been sent, the write is not repeated:
        the device state is read back and the outcome is `applied` or `unknown`.
        """
        parameters = self._check_integrity(proposal)
        decision = self._evaluate(proposal.action, proposal.target, proposal.vdom, parameters)
        self.require_writes_enabled()
        approval = self.context.auth_controller.authorize(proposal, approval_token=approval_token)

        spec = WRITE_ACTIONS[proposal.action]
        try:
            response = spec.execute(self.context.fg_client, parameters)
        except WriteOutcomeUnknownError as e:
            response = {"status": "unknown", "error": str(e)}
            logger.error("Outcome of '%s' on '%s' is unknown: %s", proposal.action, proposal.target, e)
        finally:
            self.context.invalidate_cache()

        status = response.get("status")
        ambiguous = status == "unknown"
        verification = None
        if ambiguous or (verify and status not in ("dry_run", "not_found", "error")):
            verification = self.verifier.verify(proposal, self.context)

        if ambiguous:
            proven = spec.state_proves_outcome and verification.status == VerificationStatus.VERIFIED
            outcome = WriteOutcome.APPLIED if proven else WriteOutcome.UNKNOWN
        elif status in ("dry_run", "not_found", "error"):
            outcome = WriteOutcome.NOT_APPLIED
        elif status == "partial":
            outcome = WriteOutcome.INCOMPLETE
        else:
            outcome = WriteOutcome.APPLIED

        self.context.record_trace(
            "write_executed",
            {
                "proposal_id": proposal.proposal_id,
                "action": proposal.action,
                "target": proposal.target,
                "outcome": outcome,
                "approved_by": approval.approved_by,
                "verification": verification.status.value if verification else None,
            },
        )
        return WriteResult(proposal, decision, approval, outcome, response, verification)
