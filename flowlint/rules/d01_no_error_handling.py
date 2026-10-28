"""Rule D01: Missing Error Handling and Transient Retry Configuration."""

from __future__ import annotations

from typing import List

from flowlint.models import Finding, Severity
from flowlint.parser.graph import NodeCategory, WorkflowGraph
from flowlint.parser.models import Workflow
from flowlint.rules.base import BaseRule


RISKY_ACTION_KEYWORDS = (
    "httprequest", "slack", "gmail", "postgres", "mysql", "mongo", "airtable",
    "stripe", "sendgrid", "twilio", "hubspot", "github", "s3", "graphql", "email"
)


class D01NoErrorHandling(BaseRule):
    """Detects workflows lacking global error handling and node-level retry policies."""

    id = "D01"
    name = "No error handling"
    severity = Severity.HIGH
    description = (
        "No workflow-level error handler (settings.errorWorkflow or errorTrigger) is defined, "
        "and critical network or mutating actions lack onError or retryOnFail configurations."
    )

    def check(self, workflow: Workflow, graph: WorkflowGraph) -> List[Finding]:
        findings: List[Finding] = []

        # If workflow has a designated errorWorkflow or an active errorTrigger node, it is protected
        if workflow.has_global_error_handler:
            return findings

        for idx, node in enumerate(workflow.nodes):
            if node.is_sticky_note or node.is_trigger or node.disabled:
                continue

            t_lower = node.type.lower()
            is_risky = any(kw in t_lower for kw in RISKY_ACTION_KEYWORDS)

            if is_risky and not node.has_error_handling:
                findings.append(
                    Finding(
                        rule_id=self.id,
                        severity=self.severity,
                        node_name=node.name,
                        node_id=str(node.id) if node.id is not None else None,
                        message=(
                            f"Action node '{node.name}' ({node.type}) lacks error handling or retry policies "
                            f"in a workflow without a global error handler."
                        ),
                        evidence={
                            "node_type": node.type,
                            "retryOnFail": node.retry_on_fail,
                            "onError": node.on_error,
                            "continueOnFail": node.continue_on_fail,
                            "has_global_error_handler": False,
                        },
                        location_path=f"/nodes/{idx}",
                        suggested_fix_hint="Configure 'retryOnFail: true' with maxTries, or define settings.errorWorkflow.",
                    )
                )

        return findings
