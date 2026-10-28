"""RFC 6902 JSON Patch Safety Allowlist Validator.

Enforces strict academic and security boundaries on proposed repairs:
1. Ingress triggers (webhooks, forms, chats) cannot be deleted.
2. Node types cannot be altered or substituted to evade static rules.
3. Core structural arrays (/nodes, /connections) cannot be removed.
4. Only valid RFC 6902 operations (add, replace, remove, test) are permitted.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

TRIGGER_KEYWORDS = ("trigger", "webhook", "chattrigger", "formtrigger")
NODE_INDEX_PATTERN = re.compile(r"^/nodes/(\d+)")


def validate_patch_against_allowlist(
    patch: List[Dict[str, Any]],
    workflow_dict: Dict[str, Any],
) -> Tuple[bool, List[str]]:
    """Verify that a proposed JSON patch adheres to all safety invariant rules.

    Args:
        patch: List of RFC 6902 JSON patch operation dictionaries.
        workflow_dict: Original workflow definition before patch application.

    Returns:
        (is_compliant: bool, violations: List[str])
    """
    violations: List[str] = []
    nodes = workflow_dict.get("nodes", [])

    if not isinstance(patch, list):
        return False, ["Patch must be a JSON array of RFC 6902 operations."]

    for op_idx, item in enumerate(patch):
        if not isinstance(item, dict):
            violations.append(f"Operation #{op_idx}: Item must be a JSON object.")
            continue

        op = str(item.get("op", "")).lower()
        path = str(item.get("path", ""))

        # 1. Operation code allowlist
        if op not in ("add", "replace", "remove", "test"):
            violations.append(f"Operation #{op_idx}: Disallowed op '{op}'. Must be 'add', 'replace', 'remove', or 'test'.")

        # 2. Path pointer check
        if not path.startswith("/"):
            violations.append(f"Operation #{op_idx}: Invalid RFC 6901 pointer '{path}'. Must start with '/'.")

        # 3. Disallow deleting or clearing the root nodes array
        if path in ("/nodes", "/connections") and op == "remove":
            violations.append(f"Operation #{op_idx}: Removing top-level '{path}' is strictly forbidden.")

        # 4. Disallow node type mutation (cannot alter node.type to cheat rules)
        if path.endswith("/type") and op in ("replace", "add"):
            violations.append(f"Operation #{op_idx}: Altering node type '{path}' is forbidden. Node identities must remain intact.")

        # 5. Disallow deleting ingress trigger nodes
        if op == "remove":
            match = NODE_INDEX_PATTERN.match(path)
            if match:
                node_idx = int(match.group(1))
                if 0 <= node_idx < len(nodes):
                    target_node = nodes[node_idx]
                    t_lower = str(target_node.get("type", "")).lower()
                    if any(trig in t_lower for trig in TRIGGER_KEYWORDS):
                        violations.append(
                            f"Operation #{op_idx}: Cannot delete ingress trigger node '{target_node.get('name', node_idx)}' ({t_lower})."
                        )

    return len(violations) == 0, violations
