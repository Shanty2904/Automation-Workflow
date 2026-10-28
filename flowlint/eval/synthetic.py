"""Evaluation runner for the ground-truth synthetic mutation benchmark.

Measures detection recall, accuracy, and confidence intervals across
controlled synthetic mutants (D01, D02, D03, D05, D06, D12) without
requiring manual dataset labeling.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from flowlint.eval.baselines.base import BaseBaselineAdapter
from flowlint.eval.metrics import compute_metrics_with_bootstrap
from flowlint.eval.models import (
    DefectClassEvalResult,
    EvaluationMetrics,
    SyntheticBenchmarkResult,
)
from flowlint.parser.parser import load_and_build_graph
from flowlint.rules.engine import RuleEngine

logger = logging.getLogger(__name__)


def evaluate_synthetic_corpus(
    analyzer: Union[RuleEngine, BaseBaselineAdapter],
    synthetic_dir: Path = Path("data/synthetic"),
    manifest_path: Path = Path("data/synthetic/mutations.jsonl"),
    n_bootstraps: int = 1000,
    seed: int = 42,
    include_dataflow: bool = False,
) -> SyntheticBenchmarkResult:
    """Evaluate an analyzer against the ground-truth synthetic mutation corpus.

    Args:
        analyzer: Either a FlowLint RuleEngine or a BaseBaselineAdapter.
        synthetic_dir: Directory containing mutant JSON workflow files.
        manifest_path: Path to mutations.jsonl manifest.
        n_bootstraps: Number of bootstrap iterations for 95% CIs.
        seed: Random seed for bootstrap sampling.
        include_dataflow: Whether to enable deep taint dataflow during analysis.

    Returns:
        SyntheticBenchmarkResult containing metrics per defect class and overall.
    """
    if not manifest_path.exists():
        raise FileNotFoundError(f"Synthetic manifest not found: {manifest_path}")

    # Read manifest
    mutant_records: List[Dict[str, Any]] = []
    with open(manifest_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                mutant_records.append(json.loads(line))

    tool_name = (
        f"FlowLint ({'Rules+DataFlow' if include_dataflow else 'Rules-Only'})"
        if isinstance(analyzer, RuleEngine)
        else getattr(analyzer, "name", "UnknownAnalyzer")
    )

    y_true: List[int] = []
    y_pred: List[int] = []
    mutant_results: List[Dict[str, Any]] = []

    # Map per defect class
    class_records: Dict[str, List[bool]] = {}

    for record in mutant_records:
        mutant_id = record["mutant_id"]
        defect_class = record["defect_class"]
        mutated_node_name = record["mutated_node_name"]
        location_path = record.get("location_path", "")

        mutant_file = synthetic_dir / f"{mutant_id}.json"
        if not mutant_file.exists():
            logger.warning(f"Mutant file not found: {mutant_file}")
            continue

        try:
            workflow, graph = load_and_build_graph(mutant_file)
            if isinstance(analyzer, RuleEngine):
                findings = analyzer.run(workflow, graph, include_dataflow=include_dataflow)
            else:
                findings = analyzer.analyze(workflow, graph)
        except Exception as e:
            logger.error(f"Failed to analyze mutant {mutant_id}: {e}")
            findings = []

        # Check if the specific injected defect was successfully detected
        detected = False
        for f in findings:
            if f.rule_id.upper() == defect_class.upper():
                # Node name or location match
                cycle_nodes = f.evidence.get("cycle_nodes", [])
                if (
                    f.node_name == mutated_node_name
                    or mutated_node_name in f.message
                    or (location_path and f.location_path.startswith(location_path))
                    or (location_path and location_path.startswith(f.location_path))
                    or (mutated_node_name == "Workflow")
                    or (mutated_node_name in cycle_nodes)
                ):
                    detected = True
                    break

        y_true.append(1)
        y_pred.append(1 if detected else 0)
        class_records.setdefault(defect_class, []).append(detected)

        mutant_results.append({
            "mutant_id": mutant_id,
            "defect_class": defect_class,
            "mutated_node_name": mutated_node_name,
            "detected": detected,
            "findings_count": len(findings),
        })

    # Overall metrics with bootstrap 95% CIs
    overall_metrics = compute_metrics_with_bootstrap(y_true, y_pred, n_bootstraps=n_bootstraps, seed=seed)

    # Per defect class breakdown
    per_class_results: Dict[str, DefectClassEvalResult] = {}
    for dc, detections in sorted(class_records.items()):
        gt_count = len(detections)
        det_count = sum(1 for d in detections if d)
        tp = det_count
        fn = gt_count - det_count
        fp = 0
        p = 1.0 if (tp + fp) > 0 else 0.0
        r = tp / gt_count if gt_count > 0 else 0.0
        f1 = (2 * p * r) / (p + r) if (p + r) > 0 else 0.0

        per_class_results[dc] = DefectClassEvalResult(
            defect_class=dc,
            total_ground_truth=gt_count,
            detected_count=det_count,
            metrics=EvaluationMetrics(
                tp=tp,
                fp=fp,
                fn=fn,
                precision=round(p, 4),
                recall=round(r, 4),
                f1=round(f1, 4),
            ),
        )

    return SyntheticBenchmarkResult(
        tool_name=tool_name,
        total_mutants=len(y_true),
        total_detected=sum(y_pred),
        overall_metrics=overall_metrics,
        per_defect_class=per_class_results,
        mutant_results=mutant_results,
    )
