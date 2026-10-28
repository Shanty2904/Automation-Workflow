"""Rule D10: Unknown Node Types or Invalid TypeVersion."""

from __future__ import annotations

import re
from typing import List

from flowlint.models import Finding, Severity
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.models import Workflow
from flowlint.rules.base import BaseRule


VALID_TYPE_PATTERN = re.compile(r"^(@?[a-zA-Z0-9_\-\/]+)\.([a-zA-Z0-9_\-]+)$")


class D10UnknownNodeTypes(BaseRule):
    """Detects invalid or hallucinated node types and corrupted typeVersion specifications."""

    id = "D10"
    name = "Unknown node types or invalid typeVersion"
    severity = Severity.MEDIUM
    description = (
        "Node type identifier does not conform to standard n8n package naming conventions, "
        "or the typeVersion is non-numeric, zero, or negative (characteristic of hallucinated workflows)."
    )

    def check(self, workflow: Workflow, graph: WorkflowGraph) -> List[Finding]:
        findings: List[Finding] = []

        for idx, node in enumerate(workflow.nodes):
            t = node.type.strip() if node.type else ""

            # 1. Check type string validity
            is_valid_format = bool(VALID_TYPE_PATTERN.match(t))
            if not is_valid_format or t.startswith("UNKNOWN"):
                findings.append(
                    Finding(
                        rule_id=self.id,
                        severity=self.severity,
                        node_name=node.name,
                        node_id=str(node.id) if node.id is not None else None,
                        message=f"Node '{node.name}' has invalid or non-standard type: '{t}'.",
                        evidence={"node_type": t, "issue": "malformed_type_identifier"},
                        location_path=f"/nodes/{idx}/type",
                        suggested_fix_hint="Verify node package name matches registered n8n packages.",
                    )
                )

            # 2. Check typeVersion validity
            v = node.type_version
            is_valid_version = True
            if v is None:
                is_valid_version = False
            else:
                try:
                    num_v = float(v)
                    if num_v <= 0 or num_v > 100:
                        is_valid_version = False
                except (ValueError, TypeError):
                    is_valid_version = False

            if not is_valid_version and not node.is_sticky_note:
                findings.append(
                    Finding(
                        rule_id=self.id,
                        severity=self.severity,
                        node_name=node.name,
                        node_id=str(node.id) if node.id is not None else None,
                        message=f"Node '{node.name}' specifies invalid typeVersion: '{v}'.",
                        evidence={"node_type": t, "typeVersion": v, "issue": "invalid_type_version"},
                        location_path=f"/nodes/{idx}/typeVersion",
                        suggested_fix_hint="Set typeVersion to a valid positive number (e.g., 1 or 2).",
                    )
                )

        return findings
