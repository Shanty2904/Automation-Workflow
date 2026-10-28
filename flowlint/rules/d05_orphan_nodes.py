"""Rule D05: Orphan or Unreachable Nodes and Missing Triggers."""

from __future__ import annotations

from typing import List

from flowlint.models import Finding, Severity
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.models import Workflow
from flowlint.rules.base import BaseRule


class D05OrphanNodes(BaseRule):
    """Detects disconnected orphan nodes and workflows lacking any execution trigger."""

    id = "D05"
    name = "Orphan or unreachable nodes"
    severity = Severity.LOW
    description = (
        "Functional nodes have in-degree 0 without being triggers, or the entire workflow "
        "lacks any entry-point trigger to initiate execution."
    )

    def check(self, workflow: Workflow, graph: WorkflowGraph) -> List[Finding]:
        findings: List[Finding] = []

        # 1. Missing trigger check
        active_triggers = [
            t for t in graph.triggers
            if workflow.get_node(t) and not workflow.get_node(t).disabled
        ]
        if not active_triggers:
            findings.append(
                Finding(
                    rule_id=self.id,
                    severity=Severity.MEDIUM,
                    node_name="Workflow",
                    node_id=str(workflow.id) if workflow.id is not None else None,
                    message="Workflow contains no active trigger nodes (Webhook, Cron, Schedule, Manual).",
                    evidence={"trigger_count": 0, "total_nodes": len(workflow.nodes)},
                    location_path="/nodes",
                    suggested_fix_hint="Add an entry-point trigger node (e.g. Manual Trigger, Webhook, or Schedule).",
                )
            )

        # 2. Orphan/unreachable nodes check
        unreachable = graph.get_unreachable_nodes()
        for node_name in unreachable:
            node = workflow.get_node(node_name)
            if not node or node.is_sticky_note:
                continue
            # If the node is an error trigger or LangChain subgraph component, skip
            if node.type == "n8n-nodes-base.errorTrigger" or "@n8n/n8n-nodes-langchain" in node.type:
                continue

            idx = workflow.get_node_index(node_name)
            ptr = f"/nodes/{idx}" if idx is not None else "/nodes"

            findings.append(
                Finding(
                    rule_id=self.id,
                    severity=self.severity,
                    node_name=node.name,
                    node_id=str(node.id) if node.id is not None else None,
                    message=f"Node '{node.name}' ({node.type}) is unreachable from any workflow trigger.",
                    evidence={
                        "node_type": node.type,
                        "in_degree": graph.get_execution_digraph().in_degree(node.name) if node.name in graph.get_execution_digraph() else 0,
                    },
                    location_path=ptr,
                    suggested_fix_hint="Connect this node to an upstream execution path or delete it if obsolete.",
                )
            )

        return findings
