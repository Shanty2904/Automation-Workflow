"""Persistent audit logger for workflow repair sessions.

Records all repair attempts, patch operations, verification decisions,
and execution latencies into data/repair_audit.jsonl.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path

from flowlint.repair.models import RepairAuditEntry, WorkflowRepairResult


def log_repair_audit(
    result: WorkflowRepairResult,
    audit_file: Path = Path("data/repair_audit.jsonl"),
) -> RepairAuditEntry:
    """Append a structured audit entry for the repair result."""
    now_iso = datetime.now(timezone.utc).isoformat()
    entry = RepairAuditEntry(
        timestamp=now_iso,
        workflow_name=result.workflow_name,
        target_rule_id=result.target_rule_id,
        target_node_name=result.target_node_name,
        fixer_type=result.fixer_name,
        is_success=result.is_success,
        attempts_count=len(result.attempts),
        applied_patch=result.applied_patch,
        initial_findings_count=result.initial_findings_count,
        final_findings_count=result.final_findings_count,
        duration_seconds=round(result.duration_seconds, 3),
    )

    audit_file.parent.mkdir(parents=True, exist_ok=True)
    with open(audit_file, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry.model_dump()) + "\n")

    return entry
