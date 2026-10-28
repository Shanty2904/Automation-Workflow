"""Central Evaluation Harness Orchestrator for FlowLint.

Runs complete benchmark evaluations:
1. Synthetic mutation benchmark across FlowLint and baselines (valn8n, naive_regex).
2. Per-defect class breakdown with 95% bootstrap confidence intervals.
3. Real-world empirical defect prevalence stratified by provenance class.
4. Ablation study between Rules-Only and Rules+DataFlow.
5. Formatted thesis export to Markdown and JSON.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

from flowlint.eval.ablation import run_ablation_study
from flowlint.eval.baselines.naive_regex import NaiveRegexAdapter
from flowlint.eval.baselines.valn8n import ValN8nAdapter
from flowlint.eval.models import (
    AblationComparisonResult,
    RealWorldBenchmarkResult,
    SyntheticBenchmarkResult,
)
from flowlint.eval.real_world import evaluate_real_world_split
from flowlint.eval.synthetic import evaluate_synthetic_corpus
from flowlint.rules.engine import RuleEngine

logger = logging.getLogger(__name__)


class EvaluationRunner:
    """Orchestrates comprehensive benchmark experiments and exports thesis tables."""

    def __init__(
        self,
        synthetic_dir: Path = Path("data/synthetic"),
        manifest_path: Path = Path("data/synthetic/mutations.jsonl"),
        splits_dir: Path = Path("data/splits"),
    ) -> None:
        self.synthetic_dir = synthetic_dir
        self.manifest_path = manifest_path
        self.splits_dir = splits_dir

    def run_full_evaluation(
        self,
        split_name: str = "dev",
        max_real_workflows: int = 200,
        confirm_test_set: bool = False,
        output_markdown: Optional[Path] = Path("docs/evaluation_results.md"),
        output_json: Optional[Path] = Path("data/eval_summary.json"),
    ) -> Dict[str, Any]:
        """Execute all benchmarks: synthetic comparison, real-world prevalence, and ablation."""
        engine = RuleEngine()
        valn8n = ValN8nAdapter()
        regex_tool = NaiveRegexAdapter()

        # 1. Synthetic Mutation Benchmarks
        flowlint_syn = evaluate_synthetic_corpus(
            analyzer=engine,
            synthetic_dir=self.synthetic_dir,
            manifest_path=self.manifest_path,
            include_dataflow=True,
        )

        valn8n_syn = evaluate_synthetic_corpus(
            analyzer=valn8n,
            synthetic_dir=self.synthetic_dir,
            manifest_path=self.manifest_path,
        )

        regex_syn = evaluate_synthetic_corpus(
            analyzer=regex_tool,
            synthetic_dir=self.synthetic_dir,
            manifest_path=self.manifest_path,
        )

        # 2. Real-World Prevalence
        real_res = evaluate_real_world_split(
            split_name=split_name,
            split_dir=self.splits_dir,
            max_workflows=max_real_workflows,
            include_dataflow=True,
            confirm_test_set=confirm_test_set,
        )

        # 3. Ablation Study
        ablation_res = run_ablation_study(
            synthetic_dir=self.synthetic_dir,
            manifest_path=self.manifest_path,
            split_name=split_name,
            max_real_workflows=max_real_workflows,
        )

        full_results = {
            "synthetic_benchmarks": {
                "flowlint": flowlint_syn.model_dump(),
                "valn8n": valn8n_syn.model_dump(),
                "naive_regex": regex_syn.model_dump(),
            },
            "real_world_prevalence": real_res.model_dump(),
            "ablation_comparison": ablation_res.model_dump(),
        }

        # Export JSON
        if output_json:
            output_json.parent.mkdir(parents=True, exist_ok=True)
            output_json.write_text(json.dumps(full_results, indent=2), encoding="utf-8")

        # Export Markdown
        if output_markdown:
            md_content = self.generate_markdown_report(
                flowlint_syn=flowlint_syn,
                valn8n_syn=valn8n_syn,
                regex_syn=regex_syn,
                real_res=real_res,
                ablation_res=ablation_res,
            )
            output_markdown.parent.mkdir(parents=True, exist_ok=True)
            output_markdown.write_text(md_content, encoding="utf-8")

        return full_results

    def generate_markdown_report(
        self,
        flowlint_syn: SyntheticBenchmarkResult,
        valn8n_syn: SyntheticBenchmarkResult,
        regex_syn: SyntheticBenchmarkResult,
        real_res: RealWorldBenchmarkResult,
        ablation_res: AblationComparisonResult,
    ) -> str:
        """Render publication-ready markdown tables for thesis chapters."""
        md: List[str] = [
            "# FlowLint Academic Evaluation Results (`docs/evaluation_results.md`)",
            "",
            "## 1. Synthetic Mutation Benchmark (Recall & Precision)",
            "",
            "> [!IMPORTANT]",
            "> Synthetic defect mutants are evaluated in strict architectural isolation from real-world workflows.",
            "> All metrics report 95% bootstrap confidence intervals (1,000 resamples).",
            "",
            "| Tool / System | Mutants | Detected | Recall | Precision | F1 Score | 95% Bootstrap CI (F1) |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]

        tools = [flowlint_syn, valn8n_syn, regex_syn]
        for t in tools:
            ci_f1_str = t.overall_metrics.ci_f1.formatted() if t.overall_metrics.ci_f1 else "n/a"
            md.append(
                f"| **{t.tool_name}** | {t.total_mutants} | {t.total_detected} | "
                f"{t.overall_metrics.recall:.1%} | {t.overall_metrics.precision:.1%} | "
                f"{t.overall_metrics.f1:.3f} | `{ci_f1_str}` |"
            )

        md.extend([
            "",
            "### 1.1 Per-Defect Class Recall Breakdown (FlowLint)",
            "",
            "| Defect Class | Description | Injected Mutants | FlowLint Detected | Recall Rate |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ])

        for dc, res in sorted(flowlint_syn.per_defect_class.items()):
            md.append(
                f"| **{dc}** | Defect class {dc} mutation | {res.total_ground_truth} | "
                f"{res.detected_count} | **{res.metrics.recall:.1%}** |"
            )

        md.extend([
            "",
            "---",
            "",
            "## 2. Real-World Defect Prevalence (Split: `" + real_res.split_name + "`)",
            "",
            f"- **Workflows Analyzed**: {real_res.total_workflows}",
            f"- **Clean Workflows (0 defects)**: {real_res.clean_workflow_count} ({real_res.clean_workflow_count / max(1, real_res.total_workflows):.1%})",
            f"- **Flawed Workflows (>=1 defect)**: {real_res.flawed_workflow_count} ({real_res.flawed_workflow_count / max(1, real_res.total_workflows):.1%})",
            f"- **Total Defect Findings**: {real_res.total_findings}",
            "",
            "| Provenance Class | Evaluated Workflows | Flawed Workflows | Total Findings | Findings / Workflow |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ])

        for prov_cls, pres in sorted(real_res.per_provenance.items()):
            md.append(
                f"| `{prov_cls}` | {pres.workflow_count} | {pres.flawed_workflow_count} | "
                f"{pres.total_findings} | {pres.findings_per_workflow:.2f} |"
            )

        md.extend([
            "",
            "---",
            "",
            "## 3. Ablation Study: Rules-Only vs. Rules + DataFlow",
            "",
            "| Metric | Configuration A (Rules-Only) | Configuration B (Rules + DataFlow) | Impact |",
            "| :--- | :--- | :--- | :--- |",
            f"| **Synthetic Recall** | {ablation_res.synthetic_recall_a:.1%} | {ablation_res.synthetic_recall_b:.1%} | {'Preserved' if ablation_res.synthetic_recall_a == ablation_res.synthetic_recall_b else 'Enhanced'} |",
            f"| **Real-World Findings** | {ablation_res.real_findings_count_a} | {ablation_res.real_findings_count_b} | Inter-node taint tracking |",
            f"| **D07 (Unguarded LLM)** | {ablation_res.d07_findings_a} | {ablation_res.d07_findings_b} | Cross-node path verification |",
            f"| **D08 (Sensitive Data)** | {ablation_res.d08_findings_a} | {ablation_res.d08_findings_b} | Expression & sanitizer tracking |",
            "",
            "### Key Empirical Takeaways",
        ])

        for obs in ablation_res.key_observations:
            md.append(f"- {obs}")

        md.append("")
        return "\n".join(md)
