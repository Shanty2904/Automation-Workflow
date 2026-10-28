"""Unit tests for synthetic defect mutation engine."""

import json
from pathlib import Path
import pytest

from flowlint.data.mutator import (
    generate_synthetic_corpus,
    inject_broken_expression,
    inject_exitless_cycle,
    inject_hardcoded_secret,
    inject_missing_error_handling,
    inject_mutating_http_without_retry,
    inject_orphan_node,
)


@pytest.fixture
def clean_seed_workflow():
    return {
        "nodes": [
            {
                "name": "Webhook Trigger",
                "type": "n8n-nodes-base.webhook",
                "parameters": {"path": "webhook"},
            },
            {
                "name": "HTTP Action",
                "type": "n8n-nodes-base.httpRequest",
                "retryOnFail": True,
                "maxTries": 3,
                "parameters": {
                    "method": "POST",
                    "url": "https://api.example.com",
                },
            },
        ],
        "connections": {
            "Webhook Trigger": {
                "main": [[{"node": "HTTP Action", "type": "main", "index": 0}]]
            }
        },
        "settings": {
            "errorWorkflow": "error_handler_123"
        },
    }


def test_mutation_operators(clean_seed_workflow):
    # 1. Hardcoded secret (D02)
    mut_sec, rec_sec = inject_hardcoded_secret(clean_seed_workflow)
    assert rec_sec.defect_class == "D02"
    assert "sk_live" in str(mut_sec)

    # 2. Missing error handling (D01)
    mut_err, rec_err = inject_missing_error_handling(clean_seed_workflow)
    assert rec_err.defect_class == "D01"
    assert "errorWorkflow" not in mut_err.get("settings", {})
    assert mut_err["nodes"][1].get("retryOnFail") is None

    # 3. Mutating HTTP without retry (D03)
    mut_http, rec_http = inject_mutating_http_without_retry(clean_seed_workflow)
    assert rec_http.defect_class == "D03"
    assert mut_http["nodes"][1].get("retryOnFail") is None

    # 4. Orphan node (D05)
    mut_orph, rec_orph = inject_orphan_node(clean_seed_workflow)
    assert rec_orph.defect_class == "D05"
    assert len(mut_orph["nodes"]) == 3

    # 5. Cycle (D06)
    mut_cyc, rec_cyc = inject_exitless_cycle(clean_seed_workflow)
    assert rec_cyc.defect_class == "D06"
    assert "connections" in mut_cyc

    # 6. Broken expression (D12)
    mut_expr, rec_expr = inject_broken_expression(clean_seed_workflow)
    assert rec_expr.defect_class == "D12"
    assert "Ghost_NonExistent_Node" in str(mut_expr)


def test_batch_synthetic_corpus_generation(tmp_path, clean_seed_workflow):
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir(parents=True)
    synth_dir = tmp_path / "synthetic"
    manifest_log = synth_dir / "mutations.jsonl"

    # Seed clean directory with 3 files
    for i in range(3):
        (clean_dir / f"wf_{i}.json").write_text(json.dumps(clean_seed_workflow), encoding="utf-8")

    mutants = generate_synthetic_corpus(
        clean_dir=clean_dir,
        synthetic_dir=synth_dir,
        manifest_log=manifest_log,
        num_mutants=6,
        seed=42,
    )

    assert len(mutants) == 6
    assert manifest_log.is_file()
    lines = manifest_log.read_text(encoding="utf-8").strip().split("\n")
    assert len(lines) == 6

    # Verify each mutant file exists on disk
    for m in mutants:
        assert (synth_dir / f"{m.mutant_id}.json").is_file()
