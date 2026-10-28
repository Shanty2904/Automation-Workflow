"""Unit tests for the FlowLint dataset pipeline (sources, dedup, cleaner, splits)."""

import json
from pathlib import Path
import pytest

from flowlint.data.dedup import (
    compute_canonical_hash,
    compute_structural_fingerprint,
    sanitize_for_canonical_hash,
)
from flowlint.data.sources import ProvenanceClass, load_sources_config
from flowlint.data.splitter import (
    FrozenTestSetError,
    create_dataset_splits,
    get_node_count_bucket,
)


def test_sources_configuration_loading():
    config = load_sources_config("configs/sources.yaml")
    assert len(config.sources) >= 6

    # Verify declared provenance classes are valid
    classes = {s.provenance_class for s in config.sources}
    assert ProvenanceClass.TEMPLATE_CURATED in classes
    assert ProvenanceClass.GENERATED_OR_UNVERIFIED in classes

    # Ensure no guessing/unspecified classes
    for s in config.sources:
        assert isinstance(s.provenance_class, ProvenanceClass)
        assert s.name != ""


def test_canonical_hash_invariance():
    # Two workflows with identical functional nodes/connections but different positions, IDs, and names
    wf1 = {
        "name": "Original Name",
        "versionId": "v123",
        "meta": {"instanceId": "xyz"},
        "nodes": [
            {
                "id": "uuid-1",
                "name": "Webhook Trigger",
                "type": "n8n-nodes-base.webhook",
                "position": [100, 200],
                "parameters": {"path": "test"},
            },
            {
                "id": "uuid-2",
                "name": "Send Message",
                "type": "n8n-nodes-base.slack",
                "position": [300, 200],
                "parameters": {"channel": "general"},
            },
        ],
        "connections": {
            "Webhook Trigger": {
                "main": [[{"node": "Send Message", "type": "main", "index": 0}]]
            }
        },
    }

    wf2 = {
        "name": "Cloned / Forked Name",
        "versionId": "different-v456",
        "meta": {"instanceId": "other"},
        "nodes": [
            {
                "id": "different-uuid-999",
                "name": "Webhook Trigger",
                "type": "n8n-nodes-base.webhook",
                "position": [999, 888],  # Different position
                "parameters": {"path": "test"},
            },
            {
                "id": "different-uuid-888",
                "name": "Send Message",
                "type": "n8n-nodes-base.slack",
                "position": [0, 0],
                "parameters": {"channel": "general"},
            },
        ],
        "connections": {
            "Webhook Trigger": {
                "main": [[{"node": "Send Message", "type": "main", "index": 0}]]
            }
        },
    }

    # Functional variant: different parameter
    wf3 = json.loads(json.dumps(wf1))
    wf3["nodes"][0]["parameters"]["path"] = "different_path"

    hash1 = compute_canonical_hash(wf1)
    hash2 = compute_canonical_hash(wf2)
    hash3 = compute_canonical_hash(wf3)

    assert hash1 == hash2, "Canonical hash should be invariant to position, id, name, and meta"
    assert hash1 != hash3, "Canonical hash must change when node parameters change"


def test_structural_fingerprint():
    wf1 = {
        "nodes": [
            {"type": "n8n-nodes-base.webhook", "parameters": {"a": 1}},
            {"type": "n8n-nodes-base.slack", "parameters": {"b": 2}},
        ],
        "connections": {
            "n8n-nodes-base.webhook": {"main": [[{"node": "n8n-nodes-base.slack", "type": "main", "index": 0}]]}
        },
    }

    wf2 = {
        "nodes": [
            {"type": "n8n-nodes-base.webhook", "parameters": {"a": 999}},
            {"type": "n8n-nodes-base.slack", "parameters": {"b": 888}},
        ],
        "connections": {
            "n8n-nodes-base.webhook": {"main": [[{"node": "n8n-nodes-base.slack", "type": "main", "index": 0}]]}
        },
    }

    fp1 = compute_structural_fingerprint(wf1)
    fp2 = compute_structural_fingerprint(wf2)
    assert fp1 == fp2
    assert "edges:1" in fp1
    assert "n8n-nodes-base.webhook:1" in fp1


def test_frozen_test_split_protection(tmp_path):
    manifest_file = tmp_path / "manifest.jsonl"
    splits_dir = tmp_path / "splits"

    # Create dummy manifest records
    from flowlint.data.manifest import ManifestRecord
    dummy_records = []
    for i in range(15):
        dummy_records.append(
            ManifestRecord(
                workflow_hash=f"hash_{i}",
                clean_path=f"data/clean/hash_{i}.json",
                source_name="test_source",
                commit_hash="abc",
                provenance_class="template_curated",
                original_filename=f"wf_{i}.json",
                node_count=i + 1,
                edge_count=i,
                distinct_node_types=2,
                has_ai_nodes=False,
                has_code_node=False,
                has_webhook_trigger=False,
                structural_fingerprint="edges:1|types:test:1",
            )
        )

    with manifest_file.open("w", encoding="utf-8") as f:
        for r in dummy_records:
            f.write(r.to_jsonl() + "\n")

    # First split should succeed
    res = create_dataset_splits(
        manifest_path=manifest_file,
        splits_dir=splits_dir,
        seed=42,
    )
    assert res["dev_count"] > 0
    assert res["test_count"] > 0

    # Second split without override MUST raise FrozenTestSetError
    with pytest.raises(FrozenTestSetError):
        create_dataset_splits(
            manifest_path=manifest_file,
            splits_dir=splits_dir,
            seed=42,
            force_freeze_override=False,
        )

    # Splitting with force_freeze_override=True should succeed
    res_forced = create_dataset_splits(
        manifest_path=manifest_file,
        splits_dir=splits_dir,
        seed=42,
        force_freeze_override=True,
    )
    assert res_forced["dev_count"] == res["dev_count"]
