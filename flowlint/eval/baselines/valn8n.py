"""Baseline Adapter: valn8n structural validator.

Implements / approximates the open-source valn8n tool for n8n workflows:
- Checks schema integrity, unrecognized node types, missing typeVersions (D10).
- Checks disconnected nodes without incoming or outgoing connections (D05).
- Checks disabled nodes (D11).
Lacks semantic error handling (D01), entropy secrets (D02), HTTP retry (D03),
cycle analysis (D06), LLM guards (D07), taint tracking (D08), or broken AST expressions (D12).
"""

from __future__ import annotations

from typing import List

from flowlint.eval.baselines.base import BaseBaselineAdapter
from flowlint.models import Finding, Severity
from flowlint.parser.graph import NodeCategory, WorkflowGraph
from flowlint.parser.models import Workflow


class ValN8nAdapter(BaseBaselineAdapter):
    """Structural validator baseline representing standard valn8n heuristics."""

    name: str = "valn8n"
    description: str = "Structural linter for n8n (basic schema, orphans, unknown types, disabled nodes)"

    def analyze(self, workflow: Workflow, graph: WorkflowGraph) -> List[Finding]:
        findings: List[Finding] = []

        # 1. Check for unknown node types or missing/zero typeVersion (approximates D10)
        for idx, node in enumerate(workflow.nodes):
            if not node.type or "." not in node.type:
                findings.append(
                    Finding(
                        rule_id="D10",
                        severity=Severity.MEDIUM,
                        node_name=node.name,
                        node_id=str(node.id) if node.id is not None else None,
                        message=f"valn8n: Invalid or unregistered node type '{node.type}'",
                        evidence={"node_type": node.type},
                        location_path=f"/nodes/{idx}/type",
                        suggested_fix_hint="Ensure node type is properly qualified with package namespace.",
                    )
                )

            if node.type_version is None or node.type_version <= 0:
                findings.append(
                    Finding(
                        rule_id="D10",
                        severity=Severity.LOW,
                        node_name=node.name,
                        node_id=str(node.id) if node.id is not None else None,
                        message=f"valn8n: Missing or non-positive typeVersion '{node.type_version}'",
                        evidence={"type_version": node.type_version},
                        location_path=f"/nodes/{idx}/typeVersion",
                        suggested_fix_hint="Specify a valid typeVersion >= 1.",
                    )
                )

        # 2. Check for orphan nodes (completely disconnected from graph) (approximates D05)
        for idx, node in enumerate(workflow.nodes):
            if node.is_sticky_note:
                continue
            cat = graph.graph.nodes.get(node.name, {}).get("category")
            if cat == NodeCategory.TRIGGER:
                continue

            in_deg = graph.graph.in_degree(node.name) if node.name in graph.graph else 0
            out_deg = graph.graph.out_degree(node.name) if node.name in graph.graph else 0

            if in_deg == 0 and out_deg == 0:
                findings.append(
                    Finding(
                        rule_id="D05",
                        severity=Severity.LOW,
                        node_name=node.name,
                        node_id=str(node.id) if node.id is not None else None,
                        message=f"valn8n: Disconnected orphan node '{node.name}' has no connections",
                        evidence={"in_degree": in_deg, "out_degree": out_deg},
                        location_path=f"/nodes/{idx}",
                        suggested_fix_hint="Connect or remove unused node.",
                    )
                )

        # 3. Check for disabled nodes (approximates D11)
        for idx, node in enumerate(workflow.nodes):
            if node.disabled is True:
                findings.append(
                    Finding(
                        rule_id="D11",
                        severity=Severity.LOW,
                        node_name=node.name,
                        node_id=str(node.id) if node.id is not None else None,
                        message=f"valn8n: Inactive disabled node '{node.name}' detected",
                        evidence={"disabled": True},
                        location_path=f"/nodes/{idx}/disabled",
                        suggested_fix_hint="Enable or delete inactive node.",
                    )
                )

        return findings
