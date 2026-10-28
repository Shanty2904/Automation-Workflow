"""Rule D12: Broken Expression References to Non-existent Nodes."""

from __future__ import annotations

from typing import List

from flowlint.models import Finding, Severity
from flowlint.parser.expressions import extract_node_references_from_parameters
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.models import Workflow
from flowlint.rules.base import BaseRule


class D12BrokenExpressionReferences(BaseRule):
    """Detects expressions referencing node names that do not exist in the workflow."""

    id = "D12"
    name = "Broken expression references to nonexistent nodes"
    severity = Severity.MEDIUM
    description = (
        "Parameter expressions dereference nodes ($node['...'] or $('...')) that are not present "
        "in the workflow, which causes runtime reference errors upon execution."
    )

    def check(self, workflow: Workflow, graph: WorkflowGraph) -> List[Finding]:
        findings: List[Finding] = []
        valid_node_names = set(workflow.node_map.keys())

        for idx, node in enumerate(workflow.nodes):
            if node.is_sticky_note:
                continue

            referenced_names = extract_node_references_from_parameters(node.parameters)
            broken_refs = referenced_names - valid_node_names

            for broken in sorted(list(broken_refs)):
                findings.append(
                    Finding(
                        rule_id=self.id,
                        severity=self.severity,
                        node_name=node.name,
                        node_id=str(node.id) if node.id is not None else None,
                        message=(
                            f"Expression in node '{node.name}' references non-existent node '{broken}'."
                        ),
                        evidence={
                            "broken_reference": broken,
                            "valid_nodes_sample": sorted(list(valid_node_names))[:5],
                        },
                        location_path=f"/nodes/{idx}/parameters",
                        suggested_fix_hint=f"Update expression reference to point to an existing node name instead of '{broken}'.",
                    )
                )

        return findings
