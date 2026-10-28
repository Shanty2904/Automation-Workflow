"""Rule D03: Mutating HTTP Operation Without Retry or Idempotency Safeguards."""

from __future__ import annotations

from typing import List

from flowlint.models import Finding, Severity
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.models import Workflow
from flowlint.rules.base import BaseRule

MUTATING_METHODS = ("POST", "PUT", "PATCH", "DELETE")
IDEMPOTENCY_HEADERS = ("idempotency-key", "x-idempotency-key", "client-request-id")


class D03MutatingHttp(BaseRule):
    """Detects mutating HTTP calls lacking retry policies or idempotency guards."""

    id = "D03"
    name = "Mutating HTTP call without retry or idempotency safeguard"
    severity = Severity.MEDIUM
    description = (
        "Mutating HTTP operations (POST, PUT, PATCH, DELETE) lack retry policies or idempotency "
        "headers, risking unrecovered state mutations or unintended duplicate side effects."
    )

    def check(self, workflow: Workflow, graph: WorkflowGraph) -> List[Finding]:
        findings: List[Finding] = []

        for idx, node in enumerate(workflow.nodes):
            if node.type != "n8n-nodes-base.httpRequest" or node.disabled:
                continue

            params = node.parameters or {}
            method = str(params.get("method") or params.get("requestMethod") or "GET").upper()

            if method not in MUTATING_METHODS:
                continue

            # Check if retry is configured
            has_retry = node.has_retry_protection

            # Check if headers include an idempotency safeguard
            has_idempotency = False
            headers = str(params.get("headerParameters") or params.get("headers") or "").lower()
            if any(h in headers for h in IDEMPOTENCY_HEADERS):
                has_idempotency = True

            if not has_retry and not has_idempotency:
                findings.append(
                    Finding(
                        rule_id=self.id,
                        severity=self.severity,
                        node_name=node.name,
                        node_id=str(node.id) if node.id is not None else None,
                        message=(
                            f"Mutating HTTP {method} request in '{node.name}' lacks both retryOnFail "
                            f"and idempotency header configuration."
                        ),
                        evidence={
                            "method": method,
                            "url": params.get("url", ""),
                            "retryOnFail": node.retry_on_fail,
                            "maxTries": node.max_tries,
                            "has_idempotency_header": False,
                        },
                        location_path=f"/nodes/{idx}/parameters/method" if "method" in params else f"/nodes/{idx}",
                        suggested_fix_hint="Enable 'retryOnFail: true' with maxTries >= 3, or pass an 'Idempotency-Key' header.",
                    )
                )

        return findings
