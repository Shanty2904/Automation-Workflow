"""Statistical metrics calculation and non-parametric bootstrap confidence intervals.

Implements standard academic IR metrics:
- Precision, Recall, F1 score
- Non-parametric bootstrap percentile method (1,000 resamples, 95% CI)
- Deterministic seeding for scientific reproducibility
"""

from __future__ import annotations

from typing import List, Tuple
import numpy as np

from flowlint.eval.models import ConfidenceInterval, EvaluationMetrics


def compute_basic_metrics(tp: int, fp: int, fn: int) -> Tuple[float, float, float]:
    """Compute precision, recall, and F1 given TP, FP, FN counts."""
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    return precision, recall, f1


def bootstrap_confidence_intervals(
    y_true: List[int],
    y_pred: List[int],
    n_bootstraps: int = 1000,
    seed: int = 42,
    alpha: float = 0.05,
) -> Tuple[ConfidenceInterval, ConfidenceInterval, ConfidenceInterval]:
    """Compute non-parametric bootstrap 95% confidence intervals for Precision, Recall, and F1.

    Args:
        y_true: Binary ground-truth labels (1 for defect present, 0 for clean/absent).
        y_pred: Binary predictions (1 if defect flagged, 0 otherwise).
        n_bootstraps: Number of bootstrap iterations (default 1,000).
        seed: Random seed for deterministic reproducibility.
        alpha: Significance level (0.05 corresponds to 95% CI).

    Returns:
        (ci_precision, ci_recall, ci_f1)
    """
    if len(y_true) != len(y_pred):
        raise ValueError(f"y_true and y_pred must have matching lengths: {len(y_true)} vs {len(y_pred)}")

    n = len(y_true)
    if n == 0:
        empty_ci = ConfidenceInterval(lower=0.0, upper=0.0, confidence_level=1.0 - alpha)
        return empty_ci, empty_ci, empty_ci

    y_true_arr = np.array(y_true, dtype=np.int32)
    y_pred_arr = np.array(y_pred, dtype=np.int32)

    rng = np.random.default_rng(seed)
    boot_precisions: List[float] = []
    boot_recalls: List[float] = []
    boot_f1s: List[float] = []

    for _ in range(n_bootstraps):
        idx = rng.choice(n, size=n, replace=True)
        sample_true = y_true_arr[idx]
        sample_pred = y_pred_arr[idx]

        tp = int(np.sum((sample_true == 1) & (sample_pred == 1)))
        fp = int(np.sum((sample_true == 0) & (sample_pred == 1)))
        fn = int(np.sum((sample_true == 1) & (sample_pred == 0)))

        p, r, f = compute_basic_metrics(tp, fp, fn)
        boot_precisions.append(p)
        boot_recalls.append(r)
        boot_f1s.append(f)

    lower_pct = (alpha / 2.0) * 100.0
    upper_pct = (1.0 - alpha / 2.0) * 100.0

    p_lower, p_upper = float(np.percentile(boot_precisions, lower_pct)), float(np.percentile(boot_precisions, upper_pct))
    r_lower, r_upper = float(np.percentile(boot_recalls, lower_pct)), float(np.percentile(boot_recalls, upper_pct))
    f_lower, f_upper = float(np.percentile(boot_f1s, lower_pct)), float(np.percentile(boot_f1s, upper_pct))

    ci_level = 1.0 - alpha
    return (
        ConfidenceInterval(lower=round(p_lower, 4), upper=round(p_upper, 4), confidence_level=ci_level),
        ConfidenceInterval(lower=round(r_lower, 4), upper=round(r_upper, 4), confidence_level=ci_level),
        ConfidenceInterval(lower=round(f_lower, 4), upper=round(f_upper, 4), confidence_level=ci_level),
    )


def compute_metrics_with_bootstrap(
    y_true: List[int],
    y_pred: List[int],
    n_bootstraps: int = 1000,
    seed: int = 42,
) -> EvaluationMetrics:
    """Compute overall classification metrics along with 95% bootstrap confidence intervals."""
    y_true_arr = np.array(y_true, dtype=np.int32)
    y_pred_arr = np.array(y_pred, dtype=np.int32)

    tp = int(np.sum((y_true_arr == 1) & (y_pred_arr == 1)))
    fp = int(np.sum((y_true_arr == 0) & (y_pred_arr == 1)))
    fn = int(np.sum((y_true_arr == 1) & (y_pred_arr == 0)))

    p, r, f = compute_basic_metrics(tp, fp, fn)
    ci_p, ci_r, ci_f = bootstrap_confidence_intervals(y_true, y_pred, n_bootstraps=n_bootstraps, seed=seed)

    return EvaluationMetrics(
        tp=tp,
        fp=fp,
        fn=fn,
        precision=round(p, 4),
        recall=round(r, 4),
        f1=round(f, 4),
        ci_precision=ci_p,
        ci_recall=ci_r,
        ci_f1=ci_f,
    )
