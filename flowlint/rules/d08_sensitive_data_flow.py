"""Rule D08: Sensitive Data Flow (PII or Credentials Reaching External Sinks)."""

from __future__ import annotations

import re
from typing import List, Set

from flowlint.models import Finding, Severity
from flowlint.parser.expressions import extract_all_expressions
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.models import Workflow
from flowlint.rules.base import BaseRule


SENSITIVE_FIELD_PATTERNS = [
    re.compile(r"(password|passwd|pwd)", re.IGNORECASE),
    re.compile(r"(ssn|social_security|national_id)", re.IGNORECASE),
    re.compile(r"(credit_card|card_number|cvv|cvc)", re.IGNORECASE),
    re.compile(r"(auth_token|secret_key|api_secret)", re.IGNORECASE),
]

EXTERNAL_SINKS = ("httprequest", "slack", "gmail", "email", "telegram", "webhook")


class D08SensitiveDataFlow(BaseRule):
    """Detects PII or credential fields directly dereferenced in external communication sinks."""

    id = "D08"
    name = "Sensitive data flow to external sink"
    severity = Severity.HIGH
    description = (
        "PII-like or credential attributes (e.g., passwords, SSNs, credit cards, secret keys) "
        "flow directly into external network/messaging nodes without sanitization or redaction."
    )

    def check(self, workflow: Workflow, graph: WorkflowGraph) -> List[Finding]:
        findings: List[Finding] = []

        for idx, node in enumerate(workflow.nodes):
            if node.disabled or node.is_sticky_note:
                continue

            t_lower = node.type.lower()
            if not any(sink in t_lower for sink in EXTERNAL_SINKS):
                continue

            # Check expressions in this sink node's parameters
            exprs = extract_all_expressions(node.parameters)
            detected_sensitive_refs: Set[str] = set()

            for expr in exprs:
                for pattern in SENSITIVE_FIELD_PATTERNS:
                    match = pattern.search(expr)
                    if match:
                        detected_sensitive_refs.add(match.group(0))

            if detected_sensitive_refs:
                findings.append(
                    Finding(
                        rule_id=self.id,
                        severity=self.severity,
                        node_name=node.name,
                        node_id=str(node.id) if node.id is not None else None,
                        message=(
                            f"External sink node '{node.name}' ({node.type}) references sensitive field(s): "
                            f"{', '.join(sorted(detected_sensitive_refs))} in expression parameters."
                        ),
                        evidence={
                            "sink_node": node.name,
                            "sink_type": node.type,
                            "flagged_fields": sorted(list(detected_sensitive_refs)),
                        },
                        location_path=f"/nodes/{idx}/parameters",
                        suggested_fix_hint="Redact or mask sensitive attributes using a Set or Crypto node before transmission.",
                    )
                )

        return findings
