"""Rule D06: Uncontrolled Loops or Cycles Lacking Reachable Exit Conditions."""

from __future__ import annotations

from typing import List, Set

from flowlint.models import Finding, Severity
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.models import Workflow
from flowlint.rules.base import BaseRule


BOUNDED_LOOP_TYPES = ("n8n-nodes-base.splitinbatches", "n8n-nodes-base.itemlists")


class D06UncontrolledCycles(BaseRule):
    """Detects graph cycles with no detectable termination condition or bounded iteration limit."""

    id = "D06"
    name = "Loops/cycles with no reachable exit condition"
    severity = Severity.HIGH
    description = (
        "Execution graph contains cycles (loops) that lack bounded loop controllers "
        "(e.g., SplitInBatches) or conditional exit routing, causing infinite execution loops."
    )

    def check(self, workflow: Workflow, graph: WorkflowGraph) -> List[Finding]:
        findings: List[Finding] = []
        cycles = graph.get_cycles()
        if not cycles:
            return findings

        exec_digraph = graph.get_execution_digraph()

        for cycle in cycles:
            cycle_set: Set[str] = set(cycle)

            # Check if any node in the cycle is an explicitly bounded loop construct
            has_bounded_construct = False
            for node_name in cycle:
                node = workflow.get_node(node_name)
                if node and any(bl in node.type.lower() for bl in BOUNDED_LOOP_TYPES):
                    has_bounded_construct = True
                    break

            # Check if any node in the cycle has an outgoing edge pointing OUTSIDE the cycle
            has_exit_edge = False
            for node_name in cycle:
                if node_name in exec_digraph:
                    for succ in exec_digraph.successors(node_name):
                        if succ not in cycle_set:
                            has_exit_edge = True
                            break
                if has_exit_edge:
                    break

            if not has_bounded_construct and not has_exit_edge:
                primary_node_name = cycle[0]
                idx = workflow.get_node_index(primary_node_name)
                ptr = f"/nodes/{idx}" if idx is not None else "/connections"

                findings.append(
                    Finding(
                        rule_id=self.id,
                        severity=self.severity,
                        node_name=primary_node_name,
                        node_id=str(workflow.get_node(primary_node_name).id) if workflow.get_node(primary_node_name) and workflow.get_node(primary_node_name).id is not None else None,
                        message=(
                            f"Infinite cycle detected between nodes: {' -> '.join(cycle)} -> {cycle[0]}. "
                            f"No exit branch or bounded loop controller exists."
                        ),
                        evidence={
                            "cycle_nodes": cycle,
                            "cycle_length": len(cycle),
                            "has_exit_branch": False,
                        },
                        location_path=ptr,
                        suggested_fix_hint="Insert a SplitInBatches node or an IF node with a terminal branch to break the loop.",
                    )
                )

        return findings
