"""Rule D11: Disabled Nodes on Active Execution Path."""

from __future__ import annotations

from typing import List

from flowlint.models import Finding, Severity
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.models import Workflow
from flowlint.rules.base import BaseRule


class D11DisabledNodesOnPath(BaseRule):
    """Detects disabled nodes positioned directly in the active execution path between upstream and downstream nodes."""

    id = "D11"
    name = "Disabled nodes on an active path"
    severity = Severity.LOW
    description = (
        "A node has 'disabled: true' but is connected between upstream and downstream active nodes, "
        "causing unexpected execution termination or dataflow stoppage in production."
    )

    def check(self, workflow: Workflow, graph: WorkflowGraph) -> List[Finding]:
        findings: List[Finding] = []
        raw_graph = graph.graph

        for idx, node in enumerate(workflow.nodes):
            if not node.disabled or node.is_sticky_note:
                continue

            node_name = node.name
            if node_name not in raw_graph:
                continue

            in_edges = list(raw_graph.in_edges(node_name, data=True))
            out_edges = list(raw_graph.out_edges(node_name, data=True))

            # Main execution connections
            main_in = [u for u, v, d in in_edges if d.get("conn_type") == "main"]
            main_out = [v for u, v, d in out_edges if d.get("conn_type") == "main"]

            # If node has both upstream feed and downstream consumers
            if main_in and main_out:
                # Check that at least one downstream consumer is active (not disabled)
                active_downstream = [
                    dest for dest in main_out
                    if workflow.get_node(dest) and not workflow.get_node(dest).disabled
                ]

                if active_downstream:
                    findings.append(
                        Finding(
                            rule_id=self.id,
                            severity=self.severity,
                            node_name=node.name,
                            node_id=str(node.id) if node.id is not None else None,
                            message=(
                                f"Node '{node.name}' is disabled but sits on an active path from "
                                f"{main_in} to {active_downstream}, blocking downstream execution."
                            ),
                            evidence={
                                "disabled": True,
                                "incoming_nodes": main_in,
                                "downstream_active_nodes": active_downstream,
                            },
                            location_path=f"/nodes/{idx}/disabled",
                            suggested_fix_hint="Re-enable the node or bypass its connections directly from upstream to downstream.",
                        )
                    )

        return findings
