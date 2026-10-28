"""Rule D07: Unguarded LLM-to-Action Path."""

from __future__ import annotations

from typing import List
import networkx as nx

from flowlint.models import Finding, Severity
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.models import Workflow
from flowlint.rules.base import BaseRule


ACTION_SINKS = (
    "httprequest", "slack", "gmail", "email", "postgres", "mysql",
    "mongo", "executecommand", "telegram", "airtable", "stripe", "notion"
)

GUARD_NODES = (
    "n8n-nodes-base.if", "n8n-nodes-base.switch", "n8n-nodes-base.filter", "n8n-nodes-base.wait"
)


class D07UnguardedLlmAction(BaseRule):
    """Detects paths from LLM/AI outputs directly reaching external effect sinks without human approval or validation."""

    id = "D07"
    name = "Unguarded LLM-to-action path"
    severity = Severity.HIGH
    description = (
        "AI/LLM generation output flows directly into an external action sink (HTTP, email, DB write) "
        "without an intervening validation node (IF, Switch, Filter) or human approval step."
    )

    def check(self, workflow: Workflow, graph: WorkflowGraph) -> List[Finding]:
        findings: List[Finding] = []
        exec_digraph = graph.get_execution_digraph()

        # Find all AI generation / agent nodes
        ai_nodes = [
            node for node in workflow.nodes
            if node.is_ai_node and not node.disabled and ("agent" in node.type.lower() or "chain" in node.type.lower())
        ]
        if not ai_nodes:
            return findings

        # Find external action sink nodes
        sink_nodes = [
            node for node in workflow.nodes
            if any(sink in node.type.lower() for sink in ACTION_SINKS) and not node.disabled
        ]

        for ai_node in ai_nodes:
            if ai_node.name not in exec_digraph:
                continue

            for sink_node in sink_nodes:
                if sink_node.name not in exec_digraph:
                    continue

                if nx.has_path(exec_digraph, ai_node.name, sink_node.name):
                    # Check all simple paths between AI node and sink
                    for path in nx.all_simple_paths(exec_digraph, ai_node.name, sink_node.name):
                        intermediate_nodes = path[1:-1]
                        has_guard = False
                        for inter_name in intermediate_nodes:
                            inter_node = workflow.get_node(inter_name)
                            if inter_node and any(gn in inter_node.type.lower() for gn in GUARD_NODES):
                                has_guard = True
                                break

                        if not has_guard:
                            idx = workflow.get_node_index(ai_node.name)
                            ptr = f"/nodes/{idx}" if idx is not None else "/nodes"
                            findings.append(
                                Finding(
                                    rule_id=self.id,
                                    severity=self.severity,
                                    node_name=ai_node.name,
                                    node_id=str(ai_node.id) if ai_node.id is not None else None,
                                    message=(
                                        f"Unguarded path from LLM node '{ai_node.name}' to external action "
                                        f"'{sink_node.name}': {' -> '.join(path)} lacking validation or approval."
                                    ),
                                    evidence={
                                        "source_llm_node": ai_node.name,
                                        "sink_action_node": sink_node.name,
                                        "path": path,
                                        "has_validation_guard": False,
                                    },
                                    location_path=ptr,
                                    suggested_fix_hint="Insert an IF validation node or Wait-for-Approval node between the LLM and the action sink.",
                                )
                            )
                            # One finding per (ai_node, sink_node) pair is sufficient
                            break

        return findings
