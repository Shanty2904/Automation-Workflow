"""Dataset splitting and test-set freezing module.

Creates stratified dev/test splits and draws a balanced labeling pool of 300 workflows.
Guards the frozen test split against accidental mutation or leakage.
"""

from __future__ import annotations

from collections import defaultdict
import json
import logging
from pathlib import Path
import random
from typing import Any, Dict, List, Optional, Tuple

from flowlint.data.manifest import ManifestRecord, load_manifest

logger = logging.getLogger(__name__)


def get_node_count_bucket(node_count: int) -> str:
    """Classify workflow node count into discrete stratum buckets."""
    if node_count <= 5:
        return "small_1_to_5"
    if node_count <= 15:
        return "medium_6_to_15"
    return "large_16_plus"


class FrozenTestSetError(Exception):
    """Raised when an operation attempts to overwrite or modify the frozen test split."""
    pass


def create_dataset_splits(
    manifest_path: Path = Path("data/manifest.jsonl"),
    splits_dir: Path = Path("data/splits"),
    seed: int = 42,
    test_ratio: float = 0.3,
    labeling_pool_size: int = 300,
    dev_pool_target: int = 200,
    test_pool_target: int = 100,
    max_generated_share: float = 0.25,
    force_freeze_override: bool = False,
) -> Dict[str, Any]:
    """Generate stratified dev/test splits and sample a frozen labeling pool."""
    test_file = splits_dir / "test.json"
    dev_file = splits_dir / "dev.json"
    pool_file = splits_dir / "labeling_pool.json"

    splits_dir.mkdir(parents=True, exist_ok=True)

    if test_file.exists() and not force_freeze_override:
        raise FrozenTestSetError(
            f"Test split is FROZEN at '{test_file}'. "
            "Re-splitting will invalidate past evaluations. "
            "Pass '--i-know-this-is-the-test-set' or force_freeze_override=True to overwrite."
        )

    records = load_manifest(manifest_path)
    if not records:
        raise ValueError(f"No records found in manifest at '{manifest_path}'. Clean dataset first.")

    rng = random.Random(seed)

    # 1. Stratify records by (provenance_class, node_bucket)
    strata: Dict[Tuple[str, str], List[ManifestRecord]] = defaultdict(list)
    for r in records:
        bucket = get_node_count_bucket(r.node_count)
        strata[(r.provenance_class, bucket)].append(r)

    dev_records: List[ManifestRecord] = []
    test_records: List[ManifestRecord] = []

    for stratum_key, group in strata.items():
        shuffled = list(group)
        rng.shuffle(shuffled)
        n_test = max(1, int(len(shuffled) * test_ratio)) if len(shuffled) > 1 else (1 if len(shuffled) == 1 else 0)
        
        test_part = shuffled[:n_test]
        dev_part = shuffled[n_test:]
        
        test_records.extend(test_part)
        dev_records.extend(dev_part)

    dev_hashes = [r.workflow_hash for r in dev_records]
    test_hashes = [r.workflow_hash for r in test_records]

    # Save frozen dev and test lists
    dev_file.write_text(json.dumps(dev_hashes, indent=2), encoding="utf-8")
    test_file.write_text(json.dumps(test_hashes, indent=2), encoding="utf-8")

    # 2. Draw labeling pool (300 total: 200 dev, 100 test), stratified, capping generated share
    def draw_pool_sample(
        candidate_records: List[ManifestRecord],
        target_size: int,
        split_name: str,
    ) -> List[Dict[str, Any]]:
        # Separate generated from human/curated
        generated = [r for r in candidate_records if r.provenance_class == "generated_or_unverified"]
        non_generated = [r for r in candidate_records if r.provenance_class != "generated_or_unverified"]

        max_gen = int(target_size * max_generated_share)
        rng.shuffle(generated)
        rng.shuffle(non_generated)

        sampled_gen = generated[:max_gen]
        remaining_needed = target_size - len(sampled_gen)
        sampled_non_gen = non_generated[:remaining_needed]

        # If not enough non-gen, fill remainder if available
        pool_sample = sampled_gen + sampled_non_gen
        rng.shuffle(pool_sample)

        return [
            {
                "workflow_hash": r.workflow_hash,
                "clean_path": r.clean_path,
                "split": split_name,
                "provenance_class": r.provenance_class,
                "node_count": r.node_count,
                "edge_count": r.edge_count,
                "has_ai_nodes": r.has_ai_nodes,
                "has_code_node": r.has_code_node,
            }
            for r in pool_sample[:target_size]
        ]

    pool_dev = draw_pool_sample(dev_records, dev_pool_target, "dev")
    pool_test = draw_pool_sample(test_records, test_pool_target, "test")
    full_pool = pool_dev + pool_test

    pool_file.write_text(json.dumps(full_pool, indent=2), encoding="utf-8")

    return {
        "seed": seed,
        "total_records": len(records),
        "dev_count": len(dev_hashes),
        "test_count": len(test_hashes),
        "labeling_pool_total": len(full_pool),
        "labeling_pool_dev": len(pool_dev),
        "labeling_pool_test": len(pool_test),
        "dev_file": str(dev_file),
        "test_file": str(test_file),
        "pool_file": str(pool_file),
    }
