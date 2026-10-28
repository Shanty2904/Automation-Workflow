"""Deterministic Rule-Based Fixer Baseline.

Generates precise, compliant RFC 6902 JSON patches for known defect patterns
without non-deterministic LLM sampling. Acts as the baseline comparator.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from flowlint.models import Finding

NODE_INDEX_PATTERN = re.compile(r"^/nodes/(\d+)")


class DeterministicFixer:
    """Rule-based automated fixer producing RFC 6902 patches."""

    name: str = "deterministic"
    description: str = "Deterministic rule-based patch generator"

    def propose_patch(
        self,
        finding: Finding,
        workflow_dict: Dict[str, Any],
        feedback_prompt: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Synthesize an RFC 6902 JSON patch to repair the given finding."""
        rule_id = finding.rule_id.upper()
        nodes = workflow_dict.get("nodes", [])

        # Find target node index
        target_idx: Optional[int] = None
        if finding.location_path:
            match = NODE_INDEX_PATTERN.match(finding.location_path)
            if match:
                target_idx = int(match.group(1))

        if target_idx is None:
            for idx, n in enumerate(nodes):
                if n.get("name") == finding.node_name:
                    target_idx = idx
                    break

        if target_idx is None or target_idx >= len(nodes):
            return []

        patch: List[Dict[str, Any]] = []

        # D01: No error handling -> Add retryOnFail policies to the target action
        if rule_id == "D01":
            patch.extend([
                {"op": "add", "path": f"/nodes/{target_idx}/retryOnFail", "value": True},
                {"op": "add", "path": f"/nodes/{target_idx}/maxTries", "value": 3},
                {"op": "add", "path": f"/nodes/{target_idx}/waitBetweenTries", "value": 5000},
            ])
            return patch

        # D02: Hardcoded secrets -> Replace with safe credential placeholder
        if rule_id == "D02":
            if finding.location_path and finding.location_path.startswith(f"/nodes/{target_idx}/"):
                patch.append({
                    "op": "replace",
                    "path": finding.location_path,
                    "value": "YOUR_CREDENTIAL_PLACEHOLDER",
                })
            else:
                patch.append({
                    "op": "add",
                    "path": f"/nodes/{target_idx}/parameters/token",
                    "value": "YOUR_CREDENTIAL_PLACEHOLDER",
                })
            return patch

        # D03: Mutating HTTP without retry -> Configure retry policies
        if rule_id == "D03":
            patch.extend([
                {"op": "add", "path": f"/nodes/{target_idx}/retryOnFail", "value": True},
                {"op": "add", "path": f"/nodes/{target_idx}/maxTries", "value": 3},
                {"op": "add", "path": f"/nodes/{target_idx}/waitBetweenTries", "value": 5000},
            ])
            return patch

        # D04: Unguarded webhook -> Enable header authentication
        if rule_id == "D04":
            patch.append({
                "op": "add",
                "path": f"/nodes/{target_idx}/parameters/authentication",
                "value": "headerAuth",
            })
            return patch

        # D05: Orphan nodes -> Safely disable the unused disconnected node
        if rule_id == "D05":
            patch.append({
                "op": "add",
                "path": f"/nodes/{target_idx}/disabled",
                "value": True,
            })
            return patch

        # D10: Missing typeVersion -> Set to 1
        if rule_id == "D10":
            patch.append({
                "op": "add",
                "path": f"/nodes/{target_idx}/typeVersion",
                "value": 1,
            })
            return patch

        # D11: Disabled node on active path -> Re-enable node
        if rule_id == "D11":
            patch.append({
                "op": "replace",
                "path": f"/nodes/{target_idx}/disabled",
                "value": False,
            })
            return patch

        # D12: Broken expression references -> Replace broken reference with fallback
        if rule_id == "D12":
            if finding.location_path and finding.location_path.startswith(f"/nodes/{target_idx}/"):
                patch.append({
                    "op": "replace",
                    "path": finding.location_path,
                    "value": "={{ $json.data }}",
                })
            return patch

        return []
