"""Baseline adapters for comparative academic evaluation."""

from flowlint.eval.baselines.base import BaseBaselineAdapter
from flowlint.eval.baselines.manual_import import ManualImportAdapter
from flowlint.eval.baselines.naive_regex import NaiveRegexAdapter
from flowlint.eval.baselines.valn8n import ValN8nAdapter

__all__ = [
    "BaseBaselineAdapter",
    "ValN8nAdapter",
    "NaiveRegexAdapter",
    "ManualImportAdapter",
]
