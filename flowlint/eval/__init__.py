"""FlowLint Academic Evaluation Harness Package.

Provides benchmark evaluation, baseline adapters, bootstrap confidence intervals,
empirical defect prevalence calculations, and ablation analysis.
"""

from flowlint.eval.ablation import run_ablation_study
from flowlint.eval.baselines import (
    BaseBaselineAdapter,
    ManualImportAdapter,
    NaiveRegexAdapter,
    ValN8nAdapter,
)
from flowlint.eval.metrics import (
    bootstrap_confidence_intervals,
    compute_basic_metrics,
    compute_metrics_with_bootstrap,
)
from flowlint.eval.models import (
    AblationComparisonResult,
    ConfidenceInterval,
    DefectClassEvalResult,
    EvaluationMetrics,
    ProvenancePrevalenceResult,
    RealWorldBenchmarkResult,
    SyntheticBenchmarkResult,
)
from flowlint.eval.real_world import evaluate_real_world_split
from flowlint.eval.runner import EvaluationRunner
from flowlint.eval.synthetic import evaluate_synthetic_corpus

__all__ = [
    "EvaluationRunner",
    "evaluate_synthetic_corpus",
    "evaluate_real_world_split",
    "run_ablation_study",
    "compute_basic_metrics",
    "bootstrap_confidence_intervals",
    "compute_metrics_with_bootstrap",
    "ConfidenceInterval",
    "EvaluationMetrics",
    "DefectClassEvalResult",
    "SyntheticBenchmarkResult",
    "ProvenancePrevalenceResult",
    "RealWorldBenchmarkResult",
    "AblationComparisonResult",
    "BaseBaselineAdapter",
    "ValN8nAdapter",
    "NaiveRegexAdapter",
    "ManualImportAdapter",
]
