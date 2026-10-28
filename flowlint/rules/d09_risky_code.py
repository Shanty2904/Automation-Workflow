"""Rule D09: Risky Patterns in Code and Function Nodes."""

from __future__ import annotations

import re
from typing import List, Tuple

from flowlint.models import Finding, Severity
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.models import Workflow
from flowlint.rules.base import BaseRule


CODE_NODE_TYPES = (
    "n8n-nodes-base.code", "n8n-nodes-base.function", "n8n-nodes-base.functionitem"
)

DANGEROUS_PATTERNS = [
    (re.compile(r"\beval\s*\("), "eval() dynamic code execution"),
    (re.compile(r"new\s+Function\s*\("), "Function constructor code execution"),
    (re.compile(r"\bchild_process\b"), "child_process process spawning"),
    (re.compile(r"\b(exec|execSync|spawn|spawnSync)\s*\("), "Shell command execution"),
    (re.compile(r"require\s*\(\s*['\"]fs['\"]\s*\)"), "Direct filesystem access (fs)"),
    (re.compile(r"\b(subprocess|os\.system|os\.popen)\b"), "Python system command execution"),
    (re.compile(r"__import__\s*\("), "Python dynamic import"),
]


class D09RiskyCode(BaseRule):
    """Detects dangerous APIs, command execution, and filesystem access inside Code/Function nodes."""

    id = "D09"
    name = "Risky Code-node patterns"
    severity = Severity.CRITICAL
    description = (
        "JavaScript/Python Code nodes invoke dangerous runtime APIs (eval, Function, child_process, "
        "subprocess, fs), risking remote code execution or host sandbox escape."
    )

    def check(self, workflow: Workflow, graph: WorkflowGraph) -> List[Finding]:
        findings: List[Finding] = []

        for idx, node in enumerate(workflow.nodes):
            if node.type not in CODE_NODE_TYPES or node.disabled:
                continue

            params = node.parameters or {}
            # Collect code fields
            code_snippets = [
                ("jsCode", params.get("jsCode")),
                ("pythonCode", params.get("pythonCode")),
                ("functionCode", params.get("functionCode")),
            ]

            for field_name, code_text in code_snippets:
                if not isinstance(code_text, str) or not code_text.strip():
                    continue

                for pattern, desc in DANGEROUS_PATTERNS:
                    match = pattern.search(code_text)
                    if match:
                        snippet = code_text[max(0, match.start() - 20) : min(len(code_text), match.end() + 20)].strip()
                        findings.append(
                            Finding(
                                rule_id=self.id,
                                severity=self.severity,
                                node_name=node.name,
                                node_id=str(node.id) if node.id is not None else None,
                                message=(
                                    f"Dangerous API pattern detected in '{node.name}' ({field_name}): {desc}."
                                ),
                                evidence={
                                    "field": field_name,
                                    "pattern_description": desc,
                                    "code_context": snippet,
                                },
                                location_path=f"/nodes/{idx}/parameters/{field_name}",
                                suggested_fix_hint="Refactor code to avoid dynamic eval/exec or OS subprocess execution.",
                            )
                        )

        return findings
