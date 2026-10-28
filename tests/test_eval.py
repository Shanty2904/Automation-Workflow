"""Unit and integration tests for FlowLint Academic Evaluation Harness.

Validates:
- Information retrieval metrics and bootstrap 95% confidence intervals.
- Baseline adapters (valn8n, naive_regex, manual_import).
- Synthetic mutation benchmark runner and defect class recall.
- Real-world evaluation and frozen test set guard enforcement.
- Ablation comparison and thesis markdown report generation.
"""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from flowlint.data.splitter import FrozenTestSetError
from flowlint.eval.ablation import run_ablation_study
from flowlint.eval.baselines.manual_import import ManualImportAdapter
from flowlint.eval.baselines.naive_regex import NaiveRegexAdapter
from flowlint.eval.baselines.valn8n import ValN8nAdapter
from flowlint.eval.metrics import (
    bootstrap_confidence_intervals,
    compute_basic_metrics,
    compute_metrics_with_bootstrap,
)
from flowlint.eval.real_world import evaluate_real_world_split
from flowlint.eval.runner import EvaluationRunner
from flowlint.eval.synthetic import evaluate_synthetic_corpus
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.parser import parse_workflow_json
from flowlint.rules.engine import RuleEngine


def test_basic_metrics_computation():
    """Verify precision, recall, and F1 calculations with boundary conditions."""
    p, r, f1 = compute_basic_metrics(tp=10, fp=2, fn=3)
    assert round(p, 4) == round(10 / 12, 4)
    assert round(r, 4) == round(10 / 13, 4)
    assert 0.0 < f1 < 1.0

    # Zero values
    p0, r0, f0 = compute_basic_metrics(tp=0, fp=0, fn=0)
    assert p0 == 0.0 and r0 == 0.0 and f0 == 0.0


def test_bootstrap_confidence_intervals():
    """Verify non-parametric bootstrap resampling produces bounded 95% CIs."""
    y_true = [1, 1, 1, 1, 1, 0, 0, 0, 0, 0]
    y_pred = [1, 1, 1, 1, 0, 1, 0, 0, 0, 0]

    ci_p, ci_r, ci_f1 = bootstrap_confidence_intervals(y_true, y_pred, n_bootstraps=200, seed=42)
    assert 0.0 <= ci_p.lower <= ci_p.upper <= 1.0
    assert 0.0 <= ci_r.lower <= ci_r.upper <= 1.0
    assert 0.0 <= ci_f1.lower <= ci_f1.upper <= 1.0

    metrics = compute_metrics_with_bootstrap(y_true, y_pred, n_bootstraps=200, seed=42)
    assert metrics.tp == 4
    assert metrics.fp == 1
    assert metrics.fn == 1
    assert metrics.ci_f1 is not None


def test_valn8n_baseline_adapter():
    """Verify valn8n adapter detects structural issues (unrecognized type, disabled node)."""
    data = {
        "name": "Valn8n Test Workflow",
        "nodes": [
            {"name": "Bad Type Node", "type": "unqualified_node_type", "typeVersion": 0, "parameters": {}},
            {"name": "Disabled Node", "type": "n8n-nodes-base.noOp", "typeVersion": 1, "disabled": True, "parameters": {}},
        ],
        "connections": {},
    }
    wf = parse_workflow_json(data)
    graph = WorkflowGraph(wf)

    adapter = ValN8nAdapter()
    findings = adapter.analyze(wf, graph)

    rule_ids = {f.rule_id for f in findings}
    assert "D10" in rule_ids
    assert "D11" in rule_ids


def test_naive_regex_baseline_adapter():
    """Verify naive regex keyword searches match parameter strings."""
    data = {
        "name": "Regex Test Workflow",
        "nodes": [
            {"name": "Secret Node", "type": "n8n-nodes-base.set", "parameters": {"user_password": "123"}},
            {"name": "Eval Node", "type": "n8n-nodes-base.code", "parameters": {"jsCode": "eval('2+2')"}},
        ],
        "connections": {},
    }
    wf = parse_workflow_json(data)
    graph = WorkflowGraph(wf)

    adapter = NaiveRegexAdapter()
    findings = adapter.analyze(wf, graph)

    rule_ids = {f.rule_id for f in findings}
    assert "D02" in rule_ids
    assert "D09" in rule_ids


def test_manual_import_adapter(tmp_path: Path):
    """Verify external finding importer loads JSON and CSV audit records."""
    audit_file = tmp_path / "manual_findings.json"
    audit_records = [
        {
            "workflow_name": "Test Workflow",
            "rule_id": "D01",
            "severity": "HIGH",
            "node_name": "Action Node",
            "message": "Manual audit defect",
        }
    ]
    audit_file.write_text(json.dumps(audit_records), encoding="utf-8")

    adapter = ManualImportAdapter(audit_file)
    data = {"name": "Test Workflow", "nodes": [{"name": "Action Node", "type": "n8n-nodes-base.noOp"}], "connections": {}}
    wf = parse_workflow_json(data)
    graph = WorkflowGraph(wf)

    findings = adapter.analyze(wf, graph)
    assert len(findings) == 1
    assert findings[0].rule_id == "D01"


def test_synthetic_corpus_evaluation():
    """Verify synthetic mutation benchmark evaluation on FlowLint vs valn8n."""
    engine = RuleEngine()
    valn8n = ValN8nAdapter()

    # FlowLint evaluation on synthetic mutants
    flowlint_res = evaluate_synthetic_corpus(
        analyzer=engine,
        synthetic_dir=Path("data/synthetic"),
        manifest_path=Path("data/synthetic/mutations.jsonl"),
        n_bootstraps=100,
        include_dataflow=True,
    )
    assert flowlint_res.total_mutants == 50
    # FlowLint achieves high recall (>= 80%) on synthetic benchmark
    assert flowlint_res.overall_metrics.recall >= 0.80
    assert flowlint_res.overall_metrics.f1 >= 0.85
    assert flowlint_res.overall_metrics.ci_f1 is not None

    # valn8n baseline evaluation
    valn8n_res = evaluate_synthetic_corpus(
        analyzer=valn8n,
        synthetic_dir=Path("data/synthetic"),
        manifest_path=Path("data/synthetic/mutations.jsonl"),
        n_bootstraps=100,
    )
    # valn8n lacks semantic rules, so its recall should be dramatically lower than FlowLint
    assert valn8n_res.overall_metrics.recall < flowlint_res.overall_metrics.recall


def test_real_world_evaluation_and_test_set_guard():
    """Verify real-world split evaluation and test set freeze protection."""
    # 1. Dev split evaluation succeeds without guard
    dev_res = evaluate_real_world_split(
        split_name="dev",
        split_dir=Path("data/splits"),
        max_workflows=10,
        include_dataflow=False,
    )
    assert dev_res.total_workflows == 10
    assert dev_res.clean_workflow_count + dev_res.flawed_workflow_count == 10

    # 2. Test split without confirmation raises FrozenTestSetError
    with pytest.raises(FrozenTestSetError):
        evaluate_real_world_split(
            split_name="test",
            split_dir=Path("data/splits"),
            max_workflows=5,
            confirm_test_set=False,
        )

    # 3. Test split with confirmation succeeds
    test_res = evaluate_real_world_split(
        split_name="test",
        split_dir=Path("data/splits"),
        max_workflows=5,
        confirm_test_set=True,
    )
    assert test_res.total_workflows == 5


def test_ablation_study():
    """Verify ablation study runs between Rules-Only and Rules+DataFlow."""
    res = run_ablation_study(
        synthetic_dir=Path("data/synthetic"),
        manifest_path=Path("data/synthetic/mutations.jsonl"),
        split_name="dev",
        max_real_workflows=10,
    )
    assert res.configuration_a == "Rules-Only"
    assert res.configuration_b == "Rules + DataFlow"
    assert res.synthetic_recall_a >= 0.8
    assert res.synthetic_recall_b >= 0.8
    assert len(res.key_observations) >= 3


def test_evaluation_runner_full(tmp_path: Path):
    """Verify full evaluation runner generates output markdown and json files."""
    runner = EvaluationRunner(
        synthetic_dir=Path("data/synthetic"),
        manifest_path=Path("data/synthetic/mutations.jsonl"),
        splits_dir=Path("data/splits"),
    )
    out_md = tmp_path / "evaluation_results.md"
    out_json = tmp_path / "eval_summary.json"

    results = runner.run_full_evaluation(
        split_name="dev",
        max_real_workflows=10,
        confirm_test_set=False,
        output_markdown=out_md,
        output_json=out_json,
    )

    assert "synthetic_benchmarks" in results
    assert "real_world_prevalence" in results
    assert "ablation_comparison" in results
    assert out_md.exists()
    assert out_json.exists()

    md_text = out_md.read_text(encoding="utf-8")
    assert "# FlowLint Academic Evaluation Results" in md_text
    assert "Synthetic Mutation Benchmark" in md_text
    assert "Ablation Study" in md_text
