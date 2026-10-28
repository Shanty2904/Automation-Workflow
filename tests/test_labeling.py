"""Unit tests for ground-truth labeling, taxonomy, agreement, and issue importing."""

import json
from pathlib import Path
import pytest

from flowlint.data.issues import import_issue_workflow
from flowlint.label.agreement import compute_agreement, export_disagreements_for_adjudication
from flowlint.label.models import (
    DefectAnnotation,
    TaxonomyCandidate,
    WorkflowAnnotation,
    load_taxonomy,
)


def test_taxonomy_loading():
    tax = load_taxonomy("configs/taxonomy.yaml")
    assert tax.version == "1.0.0"
    defects = tax.defects_map
    # Check that D01 through D12 and OTHER are present
    for i in range(1, 13):
        d_id = f"D{i:02d}"
        assert d_id in defects, f"Missing defect class {d_id}"
    assert "OTHER" in defects


def test_annotation_persistence_and_candidate_logging(tmp_path):
    labeled_dir = tmp_path / "labeled"
    cand_file = tmp_path / "candidates.jsonl"

    ann = WorkflowAnnotation(
        annotator_id="alice",
        workflow_hash="hash_test_123",
        taxonomy_version="1.0.0",
        annotations=[
            DefectAnnotation(defect_class="D01", node_name="HTTP Node", note="Lacks retry"),
            DefectAnnotation(defect_class="D02", node_name="HTTP Node", note="Hardcoded key"),
        ],
        is_defect_free=False,
    )
    saved_path = ann.save_to_file(labeled_dir)
    assert saved_path.is_file()

    # Read back and verify
    raw = json.loads(saved_path.read_text(encoding="utf-8"))
    assert raw["annotator_id"] == "alice"
    assert len(raw["annotations"]) == 2

    # Test candidate logging for open coding
    cand = TaxonomyCandidate(
        workflow_hash="hash_test_123",
        annotator_id="alice",
        node_name="Custom Node",
        free_text_note="Unbounded recursion detected in transform",
    )
    cand.append_to_log(cand_file)
    assert cand_file.is_file()
    lines = cand_file.read_text(encoding="utf-8").strip().split("\n")
    assert len(lines) == 1
    assert "Unbounded recursion" in lines[0]


def test_inter_rater_agreement_cohens_kappa(tmp_path):
    labeled_dir = tmp_path / "labeled"

    # Annotator 1
    ann1_a = WorkflowAnnotation(
        annotator_id="annotator_1",
        workflow_hash="wf_1",
        taxonomy_version="1.0.0",
        annotations=[DefectAnnotation(defect_class="D01", node_name="Node 1")],
    )
    ann1_b = WorkflowAnnotation(
        annotator_id="annotator_1",
        workflow_hash="wf_2",
        taxonomy_version="1.0.0",
        annotations=[DefectAnnotation(defect_class="D02", node_name="Node 2")],
    )
    ann1_a.save_to_file(labeled_dir)
    ann1_b.save_to_file(labeled_dir)

    # Annotator 2 agrees on wf_1, disagrees on wf_2 (flags D03 instead of D02)
    ann2_a = WorkflowAnnotation(
        annotator_id="annotator_2",
        workflow_hash="wf_1",
        taxonomy_version="1.0.0",
        annotations=[DefectAnnotation(defect_class="D01", node_name="Node 1")],
    )
    ann2_b = WorkflowAnnotation(
        annotator_id="annotator_2",
        workflow_hash="wf_2",
        taxonomy_version="1.0.0",
        annotations=[DefectAnnotation(defect_class="D03", node_name="Node 2")],
    )
    ann2_a.save_to_file(labeled_dir)
    ann2_b.save_to_file(labeled_dir)

    metrics = compute_agreement("annotator_1", "annotator_2", labeled_base_dir=labeled_dir)
    assert metrics["common_workflow_count"] == 2
    assert metrics["exact_match_count"] == 1
    assert metrics["exact_match_ratio"] == 0.5
    assert len(metrics["disagreements"]) == 1
    assert metrics["disagreements"][0]["workflow_hash"] == "wf_2"

    disagree_file = tmp_path / "disagreements.jsonl"
    export_disagreements_for_adjudication(metrics["disagreements"], disagree_file)
    assert disagree_file.is_file()


def test_manual_issue_import(tmp_path):
    issues_dir = tmp_path / "issues"
    clean_dir = tmp_path / "clean"
    manifest_file = tmp_path / "manifest.jsonl"

    raw_wf = {
        "nodes": [
            {"name": "Webhook", "type": "n8n-nodes-base.webhook"},
            {"name": "Slack", "type": "n8n-nodes-base.slack"},
        ],
        "connections": {
            "Webhook": {"main": [[{"node": "Slack", "type": "main", "index": 0}]]}
        },
    }

    rec = import_issue_workflow(
        raw_content=raw_wf,
        source_url="https://community.n8n.io/t/issue-12345",
        description="Slack node drops connection without retry",
        defect_class="D01",
        node_name="Slack",
        issues_dir=issues_dir,
        clean_dir=clean_dir,
        manifest_path=manifest_file,
    )

    assert rec.provenance_class == "forum_reported"
    assert (issues_dir / f"{rec.workflow_hash}.json").is_file()
    assert (issues_dir / f"{rec.workflow_hash}.meta.json").is_file()
    assert (clean_dir / f"{rec.workflow_hash}.json").is_file()
    assert manifest_file.is_file()


def test_labeling_split_guard_and_duration_auditing(tmp_path):
    pool_file = tmp_path / "labeling_pool.json"
    pool_entries = [
        {"workflow_hash": "wf_dev_1", "clean_path": "data/clean/wf_dev_1.json", "split": "dev"},
        {"workflow_hash": "wf_test_1", "clean_path": "data/clean/wf_test_1.json", "split": "test"},
    ]
    pool_file.write_text(json.dumps(pool_entries), encoding="utf-8")

    from flowlint.label.ui import LabelingSession, review_taxonomy_candidates

    # 1. Accessing test split without allow_test_set MUST raise PermissionError
    with pytest.raises(PermissionError):
        LabelingSession(
            annotator_id="alice",
            pool_path=pool_file,
            labeled_dir=tmp_path / "labeled",
            split="test",
            allow_test_set=False,
        )

    # 2. Accessing dev split succeeds and filters queue to dev
    session_dev = LabelingSession(
        annotator_id="alice",
        pool_path=pool_file,
        labeled_dir=tmp_path / "labeled",
        split="dev",
    )
    dev_queue = session_dev.get_workflows_to_label()
    assert len(dev_queue) == 1
    assert dev_queue[0]["workflow_hash"] == "wf_dev_1"

    # 3. Accessing test split with override succeeds and filters queue to test
    session_test = LabelingSession(
        annotator_id="alice",
        pool_path=pool_file,
        labeled_dir=tmp_path / "labeled",
        split="test",
        allow_test_set=True,
    )
    test_queue = session_test.get_workflows_to_label()
    assert len(test_queue) == 1
    assert test_queue[0]["workflow_hash"] == "wf_test_1"

    # 4. Verify WorkflowAnnotation duration audit fields
    ann = WorkflowAnnotation(
        annotator_id="alice",
        workflow_hash="wf_dev_1",
        taxonomy_version="1.0.0",
        started_at="2026-10-08T10:00:00Z",
        completed_at="2026-10-08T10:02:15Z",
        duration_seconds=135.0,
        is_defect_free=True,
    )
    saved_ann = ann.save_to_file(tmp_path / "labeled")
    loaded = json.loads(saved_ann.read_text(encoding="utf-8"))
    assert loaded["duration_seconds"] == 135.0
    assert loaded["started_at"] == "2026-10-08T10:00:00Z"

    # 5. Verify review_taxonomy_candidates with candidate entries
    cand_file = tmp_path / "taxonomy_candidates.jsonl"
    cand_file.write_text(
        json.dumps({"free_text_note": "Re-entrancy hazard", "node_name": "HTTP", "annotator_id": "alice"}) + "\n"
        + json.dumps({"free_text_note": "Re-entrancy hazard", "node_name": "Webhook", "annotator_id": "bob"}) + "\n"
    )
    # Should run cleanly without raising exception
    review_taxonomy_candidates(cand_file)

