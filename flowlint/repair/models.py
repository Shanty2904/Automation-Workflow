"""Data models and schemas for the FlowLint automated repair loop.

Defines RFC 6902 JSON patch operations, candidate proposals,
allowlist verification results, iterative repair attempts,
and persistent audit logging.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from flowlint.models import Finding


class PatchOperation(BaseModel):
    """RFC 6902 JSON Patch operation specification."""
    op: str  # "add", "remove", "replace", "move", "copy", "test"
    path: str  # RFC 6901 JSON pointer (e.g. "/nodes/0/parameters/retryOnFail")
    value: Optional[Any] = None
    from_: Optional[str] = Field(None, alias="from")

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {"op": self.op, "path": self.path}
        if self.value is not None:
            d["value"] = self.value
        if self.from_ is not None:
            d["from"] = self.from_
        return d


class RepairVerificationResult(BaseModel):
    """Verification outcome of applying a proposed repair patch."""
    is_valid_json: bool
    is_schema_valid: bool
    is_allowlist_compliant: bool
    allowlist_violations: List[str] = Field(default_factory=list)
    target_resolved: bool
    new_findings_introduced: int = 0
    regression_findings: List[Finding] = Field(default_factory=list)
    is_accepted: bool

    def summary_message(self) -> str:
        if self.is_accepted:
            return "Repair ACCEPTED: Target defect eliminated with zero regressions."
        reasons = []
        if not self.is_valid_json:
            reasons.append("Invalid JSON patch syntax")
        if not self.is_schema_valid:
            reasons.append("Schema validation failed")
        if not self.is_allowlist_compliant:
            reasons.append(f"Allowlist violated: {', '.join(self.allowlist_violations)}")
        if not self.target_resolved:
            reasons.append("Target defect remains unresolved")
        if self.new_findings_introduced > 0:
            reasons.append(f"{self.new_findings_introduced} regression defect(s) introduced")
        return f"Repair REJECTED: {'; '.join(reasons)}"


class RepairAttempt(BaseModel):
    """Record of a single iteration within the repair loop."""
    attempt_number: int
    patch: List[Dict[str, Any]]
    verification: RepairVerificationResult
    llm_feedback_prompt: Optional[str] = None


class WorkflowRepairResult(BaseModel):
    """Complete summary of a workflow repair session."""
    workflow_name: str
    target_rule_id: str
    target_node_name: str
    fixer_name: str
    initial_findings_count: int
    final_findings_count: int
    is_success: bool
    attempts: List[RepairAttempt] = Field(default_factory=list)
    applied_patch: List[Dict[str, Any]] = Field(default_factory=list)
    repaired_workflow: Optional[Dict[str, Any]] = None
    duration_seconds: float = 0.0


class RepairAuditEntry(BaseModel):
    """Persistent audit record written to data/repair_audit.jsonl."""
    timestamp: str
    workflow_name: str
    target_rule_id: str
    target_node_name: str
    fixer_type: str
    is_success: bool
    attempts_count: int
    applied_patch: List[Dict[str, Any]]
    initial_findings_count: int
    final_findings_count: int
    duration_seconds: float
