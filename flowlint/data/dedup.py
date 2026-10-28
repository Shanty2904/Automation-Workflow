"""Deduplication and structural fingerprinting engine for n8n workflows.

Implements:
1. Exact Canonical Hash: SHA-256 invariant to visual layout, node IDs, and top-level names.
2. Structural Fingerprint: Multiset of node types + edge count for near-duplicate clustering.
"""

from __future__ import annotations

from collections import Counter
import copy
import hashlib
import json
from typing import Any, Dict, List, Tuple


# Top-level metadata keys to strip for canonical hashing
STRIP_TOP_LEVEL_KEYS = {
    "name", "tags", "versionId", "meta", "pinData", "id", "active", "staticData"
}

# Node-level visual and surrogate keys to strip
STRIP_NODE_KEYS = {
    "position", "id", "webhookId"
}


def sanitize_for_canonical_hash(data: Dict[str, Any]) -> Dict[str, Any]:
    """Create a deep copy of workflow data with non-semantic attributes stripped."""
    clean_data: Dict[str, Any] = {}

    for k, v in data.items():
        if k in STRIP_TOP_LEVEL_KEYS:
            continue
        clean_data[k] = v

    # Clean nodes
    nodes = clean_data.get("nodes", [])
    if isinstance(nodes, list):
        clean_nodes: List[Dict[str, Any]] = []
        for node in nodes:
            if isinstance(node, dict):
                node_copy = {nk: nv for nk, nv in node.items() if nk not in STRIP_NODE_KEYS}
                clean_nodes.append(node_copy)
            else:
                clean_nodes.append(node)
        # Sort nodes by name so ordering does not affect hash
        clean_nodes.sort(key=lambda n: str(n.get("name", "")) if isinstance(n, dict) else "")
        clean_data["nodes"] = clean_nodes

    return clean_data


def compute_canonical_hash(data: Dict[str, Any]) -> str:
    """Compute deterministic SHA-256 hash of a workflow JSON."""
    sanitized = sanitize_for_canonical_hash(data)
    canonical_json_bytes = json.dumps(
        sanitized, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(canonical_json_bytes).hexdigest()


def compute_structural_fingerprint(data: Dict[str, Any]) -> str:
    """Compute loose structural fingerprint: sorted multiset of node types and total edge count."""
    nodes = data.get("nodes", [])
    type_counts = Counter()
    if isinstance(nodes, list):
        for n in nodes:
            if isinstance(n, dict):
                t = n.get("type", "UNKNOWN")
                type_counts[t] += 1

    # Count edges
    edge_count = 0
    conns = data.get("connections", {})
    if isinstance(conns, dict):
        for src, c_types in conns.items():
            if isinstance(c_types, dict):
                for _, outputs in c_types.items():
                    if isinstance(outputs, list):
                        for slot in outputs:
                            if isinstance(slot, list):
                                edge_count += len(slot)

    type_summary = ",".join(f"{k}:{v}" for k, v in sorted(type_counts.items()))
    return f"edges:{edge_count}|types:{type_summary}"
