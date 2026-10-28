"""Synthetic defect mutation engine for clean workflows.

Generates ground-truth defect mutants to measure detector recall against
under-represented defect classes (e.g., hardcoded secrets, cycles, unguarded LLMs).
Synthetic results are strictly stored and reported separately from real datasets.
"""

from __future__ import annotations

import copy
import json
import logging
from pathlib import Path
import random
from typing import Any, Callable, Dict, List, Optional, Tuple
from pydantic import BaseModel, Field

from flowlint.data.dedup import compute_canonical_hash

logger = logging.getLogger(__name__)


class SyntheticMutantRecord(BaseModel):
    """Ground-truth audit record for an injected defect mutant."""
    mutant_id: str = Field(..., description="Unique identifier of synthetic mutant")
    base_workflow_hash: str = Field(..., description="Canonical hash of the clean seed workflow")
    defect_class: str = Field(..., description="Injected defect class ID (D01-D12)")
    mutated_node_name: str = Field(..., description="Name of the node modified or created")
    mutation_operator: str = Field(..., description="Identifier of the mutation operator")
    description: str = Field(..., description="Explanation of the injected defect")
    location_path: str = Field(..., description="RFC 6901 JSON pointer to injected defect location")


def inject_hardcoded_secret(wf: Dict[str, Any], seed: int = 42) -> Tuple[Dict[str, Any], SyntheticMutantRecord]:
    """Mutate workflow by injecting a literal high-entropy API key into node parameters (D02)."""
    mutated = copy.deepcopy(wf)
    nodes = mutated.get("nodes", [])

    # Find an action or HTTP node, or fallback to first node
    target_node = None
    target_idx = 0
    for idx, n in enumerate(nodes):
        t = n.get("type", "")
        if "http" in t.lower() or "slack" in t.lower() or "gmail" in t.lower() or "webhook" not in t.lower():
            target_node = n
            target_idx = idx
            break
    if not target_node and nodes:
        target_node = nodes[0]
        target_idx = 0

    if not target_node:
        raise ValueError("Cannot mutate workflow with zero nodes")

    target_name = target_node.get("name", "Target Node")
    if "parameters" not in target_node or not isinstance(target_node["parameters"], dict):
        target_node["parameters"] = {}

    # Strip existing credentials reference if any
    target_node.pop("credentials", None)

    # Inject realistic hardcoded secret token
    injected_key = "Bearer sk_live_9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d"
    target_node["parameters"]["authentication"] = "headerAuth"
    target_node["parameters"]["headerAuthKey"] = injected_key

    mutant_id = f"mutant_D02_{compute_canonical_hash(mutated)[:12]}"
    record = SyntheticMutantRecord(
        mutant_id=mutant_id,
        base_workflow_hash=compute_canonical_hash(wf),
        defect_class="D02",
        mutated_node_name=target_name,
        mutation_operator="inject_hardcoded_secret",
        description="Replaced credential reference with literal API token in parameters.headerAuthKey.",
        location_path=f"/nodes/{target_idx}/parameters/headerAuthKey",
    )
    return mutated, record


def inject_missing_error_handling(wf: Dict[str, Any], seed: int = 42) -> Tuple[Dict[str, Any], SyntheticMutantRecord]:
    """Mutate workflow by stripping all error handling and retry configurations (D01)."""
    mutated = copy.deepcopy(wf)
    # 1. Strip top-level settings.errorWorkflow
    if "settings" in mutated and isinstance(mutated["settings"], dict):
        mutated["settings"].pop("errorWorkflow", None)

    nodes = mutated.get("nodes", [])
    # 2. Strip errorTrigger nodes if present
    mutated["nodes"] = [n for n in nodes if n.get("type") != "n8n-nodes-base.errorTrigger"]

    # 3. Strip node-level retries and error policies
    target_name = "Workflow"
    target_idx = 0
    for idx, n in enumerate(mutated["nodes"]):
        n.pop("retryOnFail", None)
        n.pop("maxTries", None)
        n.pop("onError", None)
        n.pop("continueOnFail", None)
        if "http" in n.get("type", "").lower():
            target_name = n.get("name", target_name)
            target_idx = idx

    mutant_id = f"mutant_D01_{compute_canonical_hash(mutated)[:12]}"
    record = SyntheticMutantRecord(
        mutant_id=mutant_id,
        base_workflow_hash=compute_canonical_hash(wf),
        defect_class="D01",
        mutated_node_name=target_name,
        mutation_operator="strip_error_handling",
        description="Stripped workflow errorWorkflow and removed node-level onError/retry configs.",
        location_path=f"/nodes/{target_idx}",
    )
    return mutated, record


def inject_mutating_http_without_retry(wf: Dict[str, Any], seed: int = 42) -> Tuple[Dict[str, Any], SyntheticMutantRecord]:
    """Mutate workflow to contain a mutating HTTP node (POST) lacking retry safeguards (D03)."""
    mutated = copy.deepcopy(wf)
    nodes = mutated.get("nodes", [])

    # Find or insert an HTTP request node
    http_node = None
    target_idx = 0
    for idx, n in enumerate(nodes):
        if n.get("type") == "n8n-nodes-base.httpRequest":
            http_node = n
            target_idx = idx
            break

    if not http_node:
        target_idx = len(nodes)
        http_node = {
            "name": "Mutating API Call",
            "type": "n8n-nodes-base.httpRequest",
            "typeVersion": 4.1,
            "parameters": {
                "method": "POST",
                "url": "https://api.example.com/v1/resource/create",
            },
        }
        nodes.append(http_node)
    else:
        if "parameters" not in http_node or not isinstance(http_node["parameters"], dict):
            http_node["parameters"] = {}
        http_node["parameters"]["method"] = "POST"

    http_node.pop("retryOnFail", None)
    http_node.pop("maxTries", None)

    mutant_id = f"mutant_D03_{compute_canonical_hash(mutated)[:12]}"
    record = SyntheticMutantRecord(
        mutant_id=mutant_id,
        base_workflow_hash=compute_canonical_hash(wf),
        defect_class="D03",
        mutated_node_name=http_node["name"],
        mutation_operator="inject_mutating_http_without_retry",
        description="Configured HTTP POST method without retryOnFail or idempotency safeguard.",
        location_path=f"/nodes/{target_idx}/parameters/method",
    )
    return mutated, record


def inject_orphan_node(wf: Dict[str, Any], seed: int = 42) -> Tuple[Dict[str, Any], SyntheticMutantRecord]:
    """Mutate workflow by appending a completely disconnected non-trigger node (D05)."""
    mutated = copy.deepcopy(wf)
    nodes = mutated.get("nodes", [])

    orphan_name = "Orphan_Dead_Action_Node"
    target_idx = len(nodes)
    nodes.append({
        "name": orphan_name,
        "type": "n8n-nodes-base.slack",
        "typeVersion": 1,
        "parameters": {"channel": "alerts", "text": "Unreachable payload"},
    })

    mutant_id = f"mutant_D05_{compute_canonical_hash(mutated)[:12]}"
    record = SyntheticMutantRecord(
        mutant_id=mutant_id,
        base_workflow_hash=compute_canonical_hash(wf),
        defect_class="D05",
        mutated_node_name=orphan_name,
        mutation_operator="inject_orphan_node",
        description="Added an orphan action node with in-degree 0 not connected to any trigger.",
        location_path=f"/nodes/{target_idx}",
    )
    return mutated, record


def inject_exitless_cycle(wf: Dict[str, Any], seed: int = 42) -> Tuple[Dict[str, Any], SyntheticMutantRecord]:
    """Mutate workflow by introducing a backward loop edge without an exit condition (D06)."""
    mutated = copy.deepcopy(wf)
    nodes = mutated.get("nodes", [])
    conns = mutated.setdefault("connections", {})

    if len(nodes) < 2:
        # Append two nodes to form a cycle
        n1 = "Loop_Node_A"
        n2 = "Loop_Node_B"
        nodes.append({"name": n1, "type": "n8n-nodes-base.set"})
        nodes.append({"name": n2, "type": "n8n-nodes-base.set"})
        conns[n1] = {"main": [[{"node": n2, "type": "main", "index": 0}]]}
        conns[n2] = {"main": [[{"node": n1, "type": "main", "index": 0}]]}
        target_name = n2
    else:
        # Connect last node back to first node
        first_node = nodes[0]["name"]
        last_node = nodes[-1]["name"]
        if last_node not in conns:
            conns[last_node] = {}
        conns[last_node]["main"] = [[{"node": first_node, "type": "main", "index": 0}]]
        target_name = last_node

    mutant_id = f"mutant_D06_{compute_canonical_hash(mutated)[:12]}"
    record = SyntheticMutantRecord(
        mutant_id=mutant_id,
        base_workflow_hash=compute_canonical_hash(wf),
        defect_class="D06",
        mutated_node_name=target_name,
        mutation_operator="inject_exitless_cycle",
        description="Introduced an infinite backward cycle edge into connections without an exit condition.",
        location_path=f"/connections/{target_name}",
    )
    return mutated, record


def inject_broken_expression(wf: Dict[str, Any], seed: int = 42) -> Tuple[Dict[str, Any], SyntheticMutantRecord]:
    """Mutate workflow by referencing a nonexistent node name inside an expression (D12)."""
    mutated = copy.deepcopy(wf)
    nodes = mutated.get("nodes", [])
    if not nodes:
        raise ValueError("Cannot inject expression into empty workflow")

    target_node = nodes[0]
    if "parameters" not in target_node or not isinstance(target_node["parameters"], dict):
        target_node["parameters"] = {}

    target_node["parameters"]["brokenRefField"] = "={{ $node[\"Ghost_NonExistent_Node\"].json.data }}"

    mutant_id = f"mutant_D12_{compute_canonical_hash(mutated)[:12]}"
    record = SyntheticMutantRecord(
        mutant_id=mutant_id,
        base_workflow_hash=compute_canonical_hash(wf),
        defect_class="D12",
        mutated_node_name=target_node.get("name", "Node"),
        mutation_operator="inject_broken_expression",
        description="Injected parameter expression referencing nonexistent node 'Ghost_NonExistent_Node'.",
        location_path="/nodes/0/parameters/brokenRefField",
    )
    return mutated, record


MUTATION_OPERATORS = [
    inject_hardcoded_secret,
    inject_missing_error_handling,
    inject_mutating_http_without_retry,
    inject_orphan_node,
    inject_exitless_cycle,
    inject_broken_expression,
]


def generate_synthetic_corpus(
    clean_dir: Path = Path("data/clean"),
    synthetic_dir: Path = Path("data/synthetic"),
    manifest_log: Path = Path("data/synthetic/mutations.jsonl"),
    num_mutants: int = 30,
    seed: int = 42,
) -> List[SyntheticMutantRecord]:
    """Generate a batch of synthetic defect mutants from clean workflow seeds."""
    synthetic_dir.mkdir(parents=True, exist_ok=True)
    manifest_log.parent.mkdir(parents=True, exist_ok=True)

    clean_files = sorted(list(clean_dir.glob("*.json")))
    if not clean_files:
        raise FileNotFoundError(f"No clean workflow files found in {clean_dir}.")

    rng = random.Random(seed)
    if num_mutants <= len(clean_files):
        sampled_files = rng.sample(clean_files, num_mutants)
    else:
        sampled_files = rng.choices(clean_files, k=num_mutants)

    records: List[SyntheticMutantRecord] = []

    for idx, fpath in enumerate(sampled_files):
        op = MUTATION_OPERATORS[idx % len(MUTATION_OPERATORS)]
        try:
            raw = json.loads(fpath.read_text(encoding="utf-8"))
            mutated_wf, rec = op(raw, seed=seed + idx)

            # Save mutant JSON
            mutant_path = synthetic_dir / f"{rec.mutant_id}.json"
            mutant_path.write_text(json.dumps(mutated_wf, indent=2, ensure_ascii=False), encoding="utf-8")

            # Append to mutations.jsonl
            with manifest_log.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec.model_dump(), ensure_ascii=False) + "\n")

            records.append(rec)
        except Exception as e:
            logger.warning(f"Failed to generate mutant from {fpath.name} with {op.__name__}: {e}")

    return records
