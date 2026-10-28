"""Rule D04: Unguarded Webhook Trigger Without Authentication or Deduplication."""

from __future__ import annotations

from typing import List
import networkx as nx

from flowlint.models import Finding, Severity
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.models import Workflow
from flowlint.rules.base import BaseRule


DEDUP_KEYWORDS = ("dedup", "duplicate", "cache", "redis", "ratelimit", "throttle")


class D04UnguardedWebhook(BaseRule):
    """Detects public webhook triggers with no authentication and no downstream deduplication."""

    id = "D04"
    name = "Unguarded Webhook trigger"
    severity = Severity.HIGH
    description = (
        "Webhook trigger is exposed with no authentication configuration ('none' or empty) "
        "and lacks downstream deduplication or rate-limiting guards against replay attacks."
    )

    def check(self, workflow: Workflow, graph: WorkflowGraph) -> List[Finding]:
        findings: List[Finding] = []
        exec_digraph = graph.get_execution_digraph()

        for idx, node in enumerate(workflow.nodes):
            if node.type != "n8n-nodes-base.webhook" or node.disabled:
                continue

            params = node.parameters or {}
            auth = str(params.get("authentication", "none")).lower().strip()

            # If webhook has configured authentication (basicAuth, headerAuth, jwtAuth), it's guarded
            if auth not in ("none", ""):
                continue

            # Check if any reachable downstream node performs deduplication or rate limiting
            has_downstream_guard = False
            if node.name in exec_digraph:
                successors = list(nx.descendants(exec_digraph, node.name))
                for succ_name in successors:
                    succ_node = workflow.get_node(succ_name)
                    if succ_node:
                        # Check node type or parameters for dedup
                        text_sig = f"{succ_node.name} {succ_node.type} {str(succ_node.parameters)}".lower()
                        if any(kw in text_sig for kw in DEDUP_KEYWORDS):
                            has_downstream_guard = True
                            break

            if not has_downstream_guard:
                findings.append(
                    Finding(
                        rule_id=self.id,
                        severity=self.severity,
                        node_name=node.name,
                        node_id=str(node.id) if node.id is not None else None,
                        message=(
                            f"Webhook trigger '{node.name}' has no authentication ('{auth}') "
                            f"and no downstream deduplication or rate-limiting safeguards."
                        ),
                        evidence={
                            "authentication": auth,
                            "path": params.get("path", ""),
                            "has_downstream_guard": False,
                        },
                        location_path=f"/nodes/{idx}/parameters/authentication" if "authentication" in params else f"/nodes/{idx}",
                        suggested_fix_hint="Configure webhook authentication (e.g. 'headerAuth' or 'basicAuth') or add a deduplication check.",
                    )
                )

        return findings
