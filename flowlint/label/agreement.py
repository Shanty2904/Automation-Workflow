"""Agreement metrics (Cohen's Kappa) and disagreement adjudication engine."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import numpy as np
from sklearn.metrics import cohen_kappa_score

from flowlint.label.models import WorkflowAnnotation, load_taxonomy

logger = logging.getLogger(__name__)


def load_annotator_records(
    annotator_dir: Path,
) -> Dict[str, WorkflowAnnotation]:
    """Load all completed WorkflowAnnotation files for a given annotator."""
    records: Dict[str, WorkflowAnnotation] = {}
    if not annotator_dir.is_dir():
        return records

    for p in annotator_dir.glob("*.json"):
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
            ann = WorkflowAnnotation.model_validate(raw)
            records[ann.workflow_hash] = ann
        except Exception as e:
            logger.warning(f"Failed to read annotation at {p}: {e}")
    return records


def compute_agreement(
    annotator_1_id: str,
    annotator_2_id: str,
    labeled_base_dir: Path = Path("data/labeled"),
    taxonomy_path: Optional[Path | str] = None,
) -> Dict[str, Any]:
    """Compute Cohen's Kappa overall and per defect class between two annotators."""
    dir1 = labeled_base_dir / annotator_1_id
    dir2 = labeled_base_dir / annotator_2_id

    records1 = load_annotator_records(dir1)
    records2 = load_annotator_records(dir2)

    # Intersection of workflows annotated by both
    common_hashes = sorted(list(set(records1.keys()) & set(records2.keys())))
    if not common_hashes:
        return {
            "annotator_1": annotator_1_id,
            "annotator_2": annotator_2_id,
            "common_count": 0,
            "message": "No overlapping workflows found between the two annotators.",
        }

    tax = load_taxonomy(taxonomy_path)
    defect_classes = [d.id for d in tax.defects]

    # Binary flags matrix for each annotator: shape (N, num_defects)
    kappa_per_class: Dict[str, Optional[float]] = {}
    y1_matrix = []
    y2_matrix = []

    for c in defect_classes:
        y1_c = []
        y2_c = []
        for h in common_hashes:
            a1_defs = {d.defect_class for d in records1[h].annotations}
            a2_defs = {d.defect_class for d in records2[h].annotations}
            y1_c.append(1 if c in a1_defs else 0)
            y2_c.append(1 if c in a2_defs else 0)

        # Compute Cohen's kappa for this defect class
        # If both vectors are identical and constant (e.g., both all 0s), kappa is 1.0 (perfect agreement)
        if y1_c == y2_c:
            kappa = 1.0
        else:
            try:
                kappa = float(cohen_kappa_score(y1_c, y2_c))
                if np.isnan(kappa):
                    kappa = 1.0
            except Exception:
                kappa = None

        kappa_per_class[c] = round(kappa, 4) if kappa is not None else None

    # Compute macro kappa over classes that had at least one non-zero occurrence
    valid_kappas = [
        k for c, k in kappa_per_class.items()
        if k is not None and (
            any(c in {d.defect_class for d in records1[h].annotations} for h in common_hashes)
            or any(c in {d.defect_class for d in records2[h].annotations} for h in common_hashes)
        )
    ]
    mean_kappa = round(float(np.mean(valid_kappas)), 4) if valid_kappas else 1.0

    # Compute exact match ratio
    exact_matches = 0
    disagreements: List[Dict[str, Any]] = []

    for h in common_hashes:
        a1_defs = sorted(list({d.defect_class for d in records1[h].annotations}))
        a2_defs = sorted(list({d.defect_class for d in records2[h].annotations}))
        if a1_defs == a2_defs:
            exact_matches += 1
        else:
            disagreements.append({
                "workflow_hash": h,
                "annotator_1_id": annotator_1_id,
                "annotator_2_id": annotator_2_id,
                "annotator_1_defects": a1_defs,
                "annotator_2_defects": a2_defs,
                "diff_a1_only": list(set(a1_defs) - set(a2_defs)),
                "diff_a2_only": list(set(a2_defs) - set(a1_defs)),
            })

    exact_match_ratio = round(exact_matches / len(common_hashes), 4)

    return {
        "annotator_1": annotator_1_id,
        "annotator_2": annotator_2_id,
        "common_workflow_count": len(common_hashes),
        "exact_match_count": exact_matches,
        "exact_match_ratio": exact_match_ratio,
        "macro_cohen_kappa": mean_kappa,
        "kappa_per_class": kappa_per_class,
        "disagreements": disagreements,
    }


def export_disagreements_for_adjudication(
    disagreements: List[Dict[str, Any]],
    output_path: Path = Path("data/labeled/adjudicated/disagreements.jsonl"),
) -> None:
    """Export all conflicting annotations to JSONL for thesis adjudication."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as f:
        for d in disagreements:
            f.write(json.dumps(d, ensure_ascii=False) + "\n")
