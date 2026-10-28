"""Baseline Adapter: Naive Regex Keyword Search.

Represents simple grep/regex text matching over workflow JSON contents:
- Searches for sensitive keywords ('password', 'token', 'secret', 'eval', 'exec').
- Produces substantial false positives (flagging field keys, descriptions, notes).
- Completely blind to graph topology (cannot detect D01, D03, D04, D05, D06, D07, D08, D11, D12).
"""

from __future__ import annotations

import re
from typing import List

from flowlint.eval.baselines.base import BaseBaselineAdapter
from flowlint.models import Finding, Severity
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.models import Workflow

SECRET_KEYWORD_REGEX = re.compile(r"(password|api_key|secret|token)", re.IGNORECASE)
EXEC_KEYWORD_REGEX = re.compile(r"(eval\(|exec\(|child_process)", re.IGNORECASE)


class NaiveRegexAdapter(BaseBaselineAdapter):
    """Naive regex/keyword matching baseline."""

    name: str = "naive_regex"
    description: str = "Naive textual pattern search for sensitive keywords and eval calls"

    def analyze(self, workflow: Workflow, graph: WorkflowGraph) -> List[Finding]:
        findings: List[Finding] = []

        for idx, node in enumerate(workflow.nodes):
            raw_node_str = str(node.parameters or {})

            # 1. Naive secret keyword match
            secret_match = SECRET_KEYWORD_REGEX.search(raw_node_str)
            if secret_match:
                findings.append(
                    Finding(
                        rule_id="D02",
                        severity=Severity.HIGH,
                        node_name=node.name,
                        node_id=str(node.id) if node.id is not None else None,
                        message=f"naive_regex: Keyword '{secret_match.group(0)}' matched in node parameters",
                        evidence={"matched_keyword": secret_match.group(0)},
                        location_path=f"/nodes/{idx}/parameters",
                        suggested_fix_hint="Check if parameter contains sensitive data.",
                    )
                )

            # 2. Naive dangerous code match
            exec_match = EXEC_KEYWORD_REGEX.search(raw_node_str)
            if exec_match:
                findings.append(
                    Finding(
                        rule_id="D09",
                        severity=Severity.CRITICAL,
                        node_name=node.name,
                        node_id=str(node.id) if node.id is not None else None,
                        message=f"naive_regex: Potentially dangerous execution pattern '{exec_match.group(0)}' matched",
                        evidence={"matched_pattern": exec_match.group(0)},
                        location_path=f"/nodes/{idx}/parameters",
                        suggested_fix_hint="Avoid dynamic code execution.",
                    )
                )

        return findings
