"""Evaluation models and result schemas for academic benchmarking.

Defines metric representations, bootstrap confidence intervals,
synthetic mutant evaluation records, real-world prevalence results,
and ablation configurations.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class ConfidenceInterval(BaseModel):
    """Represents a two-tailed confidence interval (e.g., 95% bootstrap)."""
    lower: float
    upper: float
    confidence_level: float = 0.95

    def formatted(self) -> str:
        return f"[{self.lower:.3f}, {self.upper:.3f}]"


class EvaluationMetrics(BaseModel):
    """Standard information retrieval / classification metrics with statistical CIs."""
    tp: int = 0
    fp: int = 0
    fn: int = 0
    precision: float = 0.0
    recall: float = 0.0
    f1: float = 0.0
    ci_precision: Optional[ConfidenceInterval] = None
    ci_recall: Optional[ConfidenceInterval] = None
    ci_f1: Optional[ConfidenceInterval] = None

    def summary_dict(self) -> Dict[str, Any]:
        return {
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "ci_precision": self.ci_precision.formatted() if self.ci_precision else None,
            "ci_recall": self.ci_recall.formatted() if self.ci_recall else None,
            "ci_f1": self.ci_f1.formatted() if self.ci_f1 else None,
        }


class DefectClassEvalResult(BaseModel):
    """Performance metrics on a specific defect class (e.g. D01, D02)."""
    defect_class: str
    total_ground_truth: int
    detected_count: int
    metrics: EvaluationMetrics


class SyntheticBenchmarkResult(BaseModel):
    """Complete evaluation report over the ground-truth synthetic mutation corpus."""
    tool_name: str
    total_mutants: int
    total_detected: int
    overall_metrics: EvaluationMetrics
    per_defect_class: Dict[str, DefectClassEvalResult] = Field(default_factory=dict)
    mutant_results: List[Dict[str, Any]] = Field(default_factory=list)


class ProvenancePrevalenceResult(BaseModel):
    """Empirical defect prevalence observed in real-world workflows by provenance class."""
    provenance_class: str
    workflow_count: int
    flawed_workflow_count: int
    total_findings: int
    findings_per_workflow: float
    by_defect_class: Dict[str, int] = Field(default_factory=dict)


class RealWorldBenchmarkResult(BaseModel):
    """Defect prevalence and distribution observed across real workflows in a split."""
    split_name: str
    total_workflows: int
    clean_workflow_count: int
    flawed_workflow_count: int
    total_findings: int
    per_provenance: Dict[str, ProvenancePrevalenceResult] = Field(default_factory=dict)
    per_defect_class: Dict[str, int] = Field(default_factory=dict)


class AblationComparisonResult(BaseModel):
    """Comparative evaluation across tool configurations (e.g. Rules vs Rules+DataFlow)."""
    configuration_a: str
    configuration_b: str
    synthetic_recall_a: float
    synthetic_recall_b: float
    synthetic_f1_a: float
    synthetic_f1_b: float
    real_findings_count_a: int
    real_findings_count_b: int
    d07_findings_a: int
    d07_findings_b: int
    d08_findings_a: int
    d08_findings_b: int
    key_observations: List[str] = Field(default_factory=list)
