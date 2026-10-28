"""Rule D02: Hardcoded Secrets and Plaintext Credential Exposure."""

from __future__ import annotations

import math
import re
from typing import Any, Dict, List, Optional, Tuple

from flowlint.models import Finding, Severity
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.models import Workflow
from flowlint.rules.base import BaseRule


SECRET_PATTERNS = [
    (re.compile(r"Bearer\s+([a-zA-Z0-9_\-\.]{20,})"), "Bearer Token"),
    (re.compile(r"(ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{36}"), "GitHub Token"),
    (re.compile(r"xox[baprs]-[0-9a-zA-Z]{10,}"), "Slack Token"),
    (re.compile(r"sk_(live|test)_[0-9a-zA-Z]{24,}"), "Stripe Secret Key"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS Access Key ID"),
    (re.compile(r"-----BEGIN [A-Z ]+ PRIVATE KEY-----"), "Private Key"),
]

SUSPICIOUS_KEY_TERMS = (
    "password", "secret", "token", "apikey", "api_key", "auth", "credential", "private_key"
)

PLACEHOLDER_SUBSTRINGS = (
    "placeholder", "your_", "your-", "dummy", "example", "change_me",
    "todo", "<api", "123456", "none", "null", "test_key", "demo"
)


def compute_shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy for a string."""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    for c in set(data):
        p_c = data.count(c) / length
        if p_c > 0:
            entropy -= p_c * math.log2(p_c)
    return entropy


def is_placeholder(val: str) -> bool:
    """Check if value is an obvious placeholder or non-secret template value."""
    v_lower = val.lower().strip()
    return any(p in v_lower for p in PLACEHOLDER_SUBSTRINGS)


class D02HardcodedSecrets(BaseRule):
    """Detects embedded plaintext passwords, API keys, and high-entropy secret tokens."""

    id = "D02"
    name = "Hardcoded secrets"
    severity = Severity.CRITICAL
    description = (
        "Raw API keys, bearer tokens, or credentials are embedded directly in node parameters "
        "or headers instead of secure n8n credential references or environment variables."
    )

    def _scan_dict(
        self,
        obj: Any,
        current_path: str,
        results: List[Tuple[str, str, str]],  # (json_pointer, matched_pattern, secret_snippet)
    ) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                self._scan_dict(v, f"{current_path}/{k}", results)
        elif isinstance(obj, list):
            for i, item in enumerate(obj):
                self._scan_dict(item, f"{current_path}/{i}", results)
        elif isinstance(obj, str):
            val = obj.strip()
            # Skip n8n expressions (prefixed with '=' or wrapped in '{{ }}')
            if val.startswith("=") or ("{{" in val and "}}" in val):
                return
            if len(val) < 12 or is_placeholder(val):
                return

            # 1. Check known signature patterns
            for pattern, pattern_name in SECRET_PATTERNS:
                if pattern.search(val):
                    snippet = val[:6] + "..." + val[-4:] if len(val) > 12 else "***"
                    results.append((current_path, pattern_name, snippet))
                    return

            # 2. Check parameter name context + Shannon entropy
            path_lower = current_path.lower()
            if any(term in path_lower for term in SUSPICIOUS_KEY_TERMS):
                entropy = compute_shannon_entropy(val)
                if entropy >= 3.8 and len(val) >= 20:
                    snippet = val[:4] + "..." + val[-4:]
                    results.append((current_path, f"High-Entropy Secret (H={entropy:.2f})", snippet))

    def check(self, workflow: Workflow, graph: WorkflowGraph) -> List[Finding]:
        findings: List[Finding] = []

        for idx, node in enumerate(workflow.nodes):
            if node.is_sticky_note:
                continue

            detected_secrets: List[Tuple[str, str, str]] = []
            self._scan_dict(node.parameters, f"/nodes/{idx}/parameters", detected_secrets)

            for pointer, pattern_type, snippet in detected_secrets:
                findings.append(
                    Finding(
                        rule_id=self.id,
                        severity=self.severity,
                        node_name=node.name,
                        node_id=str(node.id) if node.id is not None else None,
                        message=(
                            f"Hardcoded secret detected in node '{node.name}' at '{pointer}': {pattern_type}."
                        ),
                        evidence={
                            "detection_type": pattern_type,
                            "pointer": pointer,
                            "redacted_value": snippet,
                        },
                        location_path=pointer,
                        suggested_fix_hint="Replace literal token with an n8n credential reference or $env.VARIABLE.",
                    )
                )

        return findings
