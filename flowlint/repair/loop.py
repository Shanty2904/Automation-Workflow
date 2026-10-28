"""Automated iterative repair and verification loop for n8n workflows.

Implements the multi-stage repair workflow:
1. Propose candidate RFC 6902 JSON patch (via Ollama LLM or Deterministic Fixer).
2. Validate patch against safety allowlist (blocking trigger removal & type changes).
3. Apply patch transactionally via RFC 6902 engine.
4. Validate schema structure and Pydantic workflow model integrity.
5. Re-run FlowLint static analysis (rules D01-D12 + taint dataflow).
6. Verify target defect elimination with ZERO regressions.
7. Iteratively feed back compiler/linter diagnostics up to max_retries.
"""

from __future__ import annotations

import copy
import logging
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Union
import jsonpatch

from flowlint.models import Finding
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.parser import parse_workflow_json, validate_workflow_structure
from flowlint.repair.allowlist import validate_patch_against_allowlist
from flowlint.repair.audit import log_repair_audit
from flowlint.repair.deterministic import DeterministicFixer
from flowlint.repair.models import (
    RepairAttempt,
    RepairVerificationResult,
    WorkflowRepairResult,
)
from flowlint.repair.ollama_client import OllamaFixer
from flowlint.rules.engine import RuleEngine

logger = logging.getLogger(__name__)


class RepairLoop:
    """Iterative repair orchestrator with static verification and regression guards."""

    def __init__(
        self,
        engine: Optional[RuleEngine] = None,
        max_retries: int = 3,
        audit_file: Path = Path("data/repair_audit.jsonl"),
    ) -> None:
        self.engine = engine if engine is not None else RuleEngine()
        self.max_retries = max_retries
        self.audit_file = audit_file

    def repair_workflow(
        self,
        workflow_dict: Dict[str, Any],
        target_finding: Finding,
        fixer: Optional[Union[DeterministicFixer, OllamaFixer]] = None,
        audit: bool = True,
    ) -> WorkflowRepairResult:
        """Execute the repair loop on a workflow targeting a specific finding."""
        start_time = time.time()
        fixer_instance = fixer if fixer is not None else DeterministicFixer()
        wf_name = str(workflow_dict.get("name", "Unnamed Workflow"))

        # 1. Establish baseline findings
        try:
            initial_wf = parse_workflow_json(workflow_dict)
            initial_graph = WorkflowGraph(initial_wf)
            initial_findings = self.engine.run(initial_wf, initial_graph, include_dataflow=True)
        except Exception as e:
            logger.error(f"Cannot parse baseline workflow for repair: {e}")
            initial_findings = [target_finding]

        initial_keys = {(f.rule_id, f.node_name) for f in initial_findings}

        current_dict = copy.deepcopy(workflow_dict)
        attempts: List[RepairAttempt] = []
        feedback_prompt: Optional[str] = None
        is_success = False
        applied_patch: List[Dict[str, Any]] = []
        final_workflow_dict: Optional[Dict[str, Any]] = None
        final_findings = initial_findings

        for attempt_idx in range(1, self.max_retries + 1):
            # A. Propose patch
            try:
                patch = fixer_instance.propose_patch(
                    target_finding,
                    current_dict,
                    feedback_prompt=feedback_prompt,
                )
            except Exception as e:
                logger.warning(f"Fixer proposal failed: {e}")
                patch = []

            if not patch:
                verif = RepairVerificationResult(
                    is_valid_json=False,
                    is_schema_valid=False,
                    is_allowlist_compliant=False,
                    allowlist_violations=["Fixer produced an empty or invalid patch."],
                    target_resolved=False,
                    is_accepted=False,
                )
                attempts.append(RepairAttempt(
                    attempt_number=attempt_idx,
                    patch=[],
                    verification=verif,
                    llm_feedback_prompt=feedback_prompt,
                ))
                feedback_prompt = "Patch was empty. Please propose valid RFC 6902 operations."
                continue

            # B. Validate against safety allowlist
            is_allowed, violations = validate_patch_against_allowlist(patch, current_dict)
            if not is_allowed:
                verif = RepairVerificationResult(
                    is_valid_json=True,
                    is_schema_valid=False,
                    is_allowlist_compliant=False,
                    allowlist_violations=violations,
                    target_resolved=False,
                    is_accepted=False,
                )
                attempts.append(RepairAttempt(
                    attempt_number=attempt_idx,
                    patch=patch,
                    verification=verif,
                    llm_feedback_prompt=feedback_prompt,
                ))
                feedback_prompt = f"Safety allowlist violated: {'; '.join(violations)}. Do not delete triggers or alter node types."
                continue

            # C. Transactionally apply patch via RFC 6902
            try:
                patched_dict = jsonpatch.apply_patch(current_dict, patch, in_place=False)
            except Exception as e:
                verif = RepairVerificationResult(
                    is_valid_json=False,
                    is_schema_valid=False,
                    is_allowlist_compliant=True,
                    allowlist_violations=[],
                    target_resolved=False,
                    is_accepted=False,
                )
                attempts.append(RepairAttempt(
                    attempt_number=attempt_idx,
                    patch=patch,
                    verification=verif,
                    llm_feedback_prompt=feedback_prompt,
                ))
                feedback_prompt = f"Failed to apply JSON patch: {e}. Check path existence and operation semantics."
                continue

            # D. Schema validation
            is_valid_schema, schema_reason = validate_workflow_structure(patched_dict)
            if not is_valid_schema:
                verif = RepairVerificationResult(
                    is_valid_json=True,
                    is_schema_valid=False,
                    is_allowlist_compliant=True,
                    allowlist_violations=[],
                    target_resolved=False,
                    is_accepted=False,
                )
                attempts.append(RepairAttempt(
                    attempt_number=attempt_idx,
                    patch=patch,
                    verification=verif,
                    llm_feedback_prompt=feedback_prompt,
                ))
                feedback_prompt = f"Schema validation failed: {schema_reason}. Workflow structure was corrupted."
                continue

            try:
                repaired_wf = parse_workflow_json(patched_dict)
                repaired_graph = WorkflowGraph(repaired_wf)
            except Exception as e:
                verif = RepairVerificationResult(
                    is_valid_json=True,
                    is_schema_valid=False,
                    is_allowlist_compliant=True,
                    target_resolved=False,
                    is_accepted=False,
                )
                attempts.append(RepairAttempt(
                    attempt_number=attempt_idx,
                    patch=patch,
                    verification=verif,
                    llm_feedback_prompt=feedback_prompt,
                ))
                feedback_prompt = f"Pydantic workflow parsing failed: {e}."
                continue

            # E. Re-run FlowLint analysis
            repaired_findings = self.engine.run(repaired_wf, repaired_graph, include_dataflow=True)

            # Check target defect resolution
            target_still_present = any(
                f.rule_id == target_finding.rule_id and f.node_name == target_finding.node_name
                for f in repaired_findings
            )
            target_resolved = not target_still_present

            # Check regressions
            regressions = [
                f for f in repaired_findings
                if (f.rule_id, f.node_name) not in initial_keys
            ]

            is_accepted = target_resolved and len(regressions) == 0

            verif = RepairVerificationResult(
                is_valid_json=True,
                is_schema_valid=True,
                is_allowlist_compliant=True,
                target_resolved=target_resolved,
                new_findings_introduced=len(regressions),
                regression_findings=regressions,
                is_accepted=is_accepted,
            )

            attempts.append(RepairAttempt(
                attempt_number=attempt_idx,
                patch=patch,
                verification=verif,
                llm_feedback_prompt=feedback_prompt,
            ))

            if is_accepted:
                is_success = True
                applied_patch = patch
                final_workflow_dict = patched_dict
                final_findings = repaired_findings
                break
            else:
                if not target_resolved:
                    feedback_prompt = f"Target defect {target_finding.rule_id} on node '{target_finding.node_name}' is still present."
                else:
                    reg_rules = [r.rule_id for r in regressions]
                    feedback_prompt = f"Patch introduced regression defects: {reg_rules}. Please fix without causing new defects."

        duration = time.time() - start_time
        result = WorkflowRepairResult(
            workflow_name=wf_name,
            target_rule_id=target_finding.rule_id,
            target_node_name=target_finding.node_name,
            fixer_name=fixer_instance.name,
            initial_findings_count=len(initial_findings),
            final_findings_count=len(final_findings),
            is_success=is_success,
            attempts=attempts,
            applied_patch=applied_patch,
            repaired_workflow=final_workflow_dict,
            duration_seconds=duration,
        )

        if audit:
            try:
                log_repair_audit(result, self.audit_file)
            except Exception as e:
                logger.warning(f"Failed to log repair audit: {e}")

        return result
