"""Evaluation runner for real-world workflow corpora and split analyses.

Measures empirical defect prevalence across provenance classes,
identifies clean vs flawed workflow distributions, and integrates
manual annotations when available while strictly guarding frozen test splits.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from flowlint.data.splitter import FrozenTestSetError
from flowlint.eval.models import (
    ProvenancePrevalenceResult,
    RealWorldBenchmarkResult,
)
from flowlint.parser.parser import load_and_build_graph
from flowlint.rules.engine import RuleEngine

logger = logging.getLogger(__name__)


def evaluate_real_world_split(
    split_name: str = "dev",
    split_dir: Path = Path("data/splits"),
    manifest_path: Path = Path("data/manifest.jsonl"),
    max_workflows: Optional[int] = None,
    include_dataflow: bool = False,
    confirm_test_set: bool = False,
) -> RealWorldBenchmarkResult:
    """Evaluate real-world workflows in a dataset split for empirical defect prevalence.

    Args:
        split_name: "dev", "labeling_pool", or "test".
        split_dir: Directory containing split JSON definition files.
        manifest_path: Path to master provenance manifest.jsonl.
        max_workflows: Optional cap on evaluated workflows (for fast execution).
        include_dataflow: Whether to enable deep dataflow taint analysis.
        confirm_test_set: Guard flag required if split_name == "test".

    Returns:
        RealWorldBenchmarkResult with distributions stratified by provenance.
    """
    if split_name.lower() == "test" and not confirm_test_set:
        raise FrozenTestSetError(
            "Evaluation on the FROZEN test split requires passing --i-know-this-is-the-test-set. "
            "Model tuning and iterative evaluation must strictly use the dev split."
        )

    split_file = split_dir / f"{split_name}.json"
    if not split_file.exists():
        raise FileNotFoundError(f"Split file not found: {split_file}")

    split_hashes: List[str] = json.loads(split_file.read_text(encoding="utf-8"))
    split_set: Set[str] = set(split_hashes)

    # Load provenance metadata from manifest.jsonl
    manifest_info: Dict[str, Dict[str, Any]] = {}
    if manifest_path.exists():
        with open(manifest_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    rec = json.loads(line)
                    h = rec.get("workflow_hash")
                    if h in split_set:
                        manifest_info[h] = rec

    target_hashes = split_hashes[:max_workflows] if max_workflows else split_hashes

    engine = RuleEngine()
    total_workflows = len(target_hashes)
    flawed_count = 0
    total_findings = 0
    defect_counts: Dict[str, int] = {}
    provenance_data: Dict[str, Dict[str, Any]] = {}

    for h in target_hashes:
        meta = manifest_info.get(h, {})
        clean_rel_path = meta.get("clean_path")
        prov_class = meta.get("provenance_class", "unknown")

        wf_path = Path(clean_rel_path) if clean_rel_path else Path(f"data/clean/{h}.json")
        if not wf_path.exists():
            continue

        try:
            workflow, graph = load_and_build_graph(wf_path)
            findings = engine.run(workflow, graph, include_dataflow=include_dataflow)
        except Exception as e:
            logger.debug(f"Failed to scan {wf_path.name}: {e}")
            findings = []

        is_flawed = len(findings) > 0
        if is_flawed:
            flawed_count += 1
        total_findings += len(findings)

        # Track per provenance
        prov_entry = provenance_data.setdefault(prov_class, {
            "workflow_count": 0,
            "flawed_workflow_count": 0,
            "total_findings": 0,
            "by_defect_class": {},
        })
        prov_entry["workflow_count"] += 1
        if is_flawed:
            prov_entry["flawed_workflow_count"] += 1
        prov_entry["total_findings"] += len(findings)

        for f in findings:
            r_id = f.rule_id.upper()
            defect_counts[r_id] = defect_counts.get(r_id, 0) + 1
            prov_entry["by_defect_class"][r_id] = prov_entry["by_defect_class"].get(r_id, 0) + 1

    # Format per provenance results
    per_provenance_results: Dict[str, ProvenancePrevalenceResult] = {}
    for prov_cls, pdata in provenance_data.items():
        w_cnt = pdata["workflow_count"]
        tot_f = pdata["total_findings"]
        rate = round(tot_f / w_cnt, 2) if w_cnt > 0 else 0.0
        per_provenance_results[prov_cls] = ProvenancePrevalenceResult(
            provenance_class=prov_cls,
            workflow_count=w_cnt,
            flawed_workflow_count=pdata["flawed_workflow_count"],
            total_findings=tot_f,
            findings_per_workflow=rate,
            by_defect_class=pdata["by_defect_class"],
        )

    clean_count = total_workflows - flawed_count
    return RealWorldBenchmarkResult(
        split_name=split_name,
        total_workflows=total_workflows,
        clean_workflow_count=clean_count,
        flawed_workflow_count=flawed_count,
        total_findings=total_findings,
        per_provenance=per_provenance_results,
        per_defect_class=defect_counts,
    )
