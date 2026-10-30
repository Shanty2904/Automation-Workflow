"""Command line interface for FlowLint.

Provides commands for dataset curation, labeling, static analysis, and LLM repair.
"""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional
import copy
import json
import typer
from rich.console import Console
from rich.table import Table

from flowlint.data.cleaner import clean_raw_dataset
from flowlint.data.collector import collect_all_sources
from flowlint.data.issues import import_issue_workflow
from flowlint.data.mutator import generate_synthetic_corpus
from flowlint.data.splitter import FrozenTestSetError, create_dataset_splits
from flowlint.data.stats import generate_stats_report, generate_threats_to_validity
from flowlint.label.agreement import compute_agreement, export_disagreements_for_adjudication
from flowlint.label.ui import LabelingSession, review_taxonomy_candidates

app = typer.Typer(
    name="flowlint",
    help="FlowLint: Static analyzer and LLM-assisted repair tool for n8n workflows.",
    no_args_is_help=True,
)
data_app = typer.Typer(help="Dataset collection, validation, deduplication, mutation, and splitting.")
label_app = typer.Typer(help="Manual workflow labeling, agreement metrics, and adjudication.")
eval_app = typer.Typer(help="Academic evaluation harness, baseline comparisons, and ablation studies.")

app.add_typer(data_app, name="data")
app.add_typer(label_app, name="label")
app.add_typer(eval_app, name="eval")

console = Console()


@data_app.command("collect")
def data_collect(
    config: Path = typer.Option(Path("configs/sources.yaml"), "--config", "-c", help="Path to sources.yaml"),
    raw_dir: Path = typer.Option(Path("data/raw"), "--raw-dir", help="Directory for raw repository clones"),
    refresh: bool = typer.Option(False, "--refresh", help="Force re-cloning existing repositories"),
) -> None:
    """Collect declared repositories via shallow git clone."""
    console.print("[bold cyan]Starting dataset collection from declared sources...[/bold cyan]")
    results = collect_all_sources(config_path=config, raw_dir=raw_dir, refresh=refresh)

    table = Table(title="Repository Collection Status", show_header=True, header_style="bold magenta")
    table.add_column("Source Name", style="cyan")
    table.add_column("Status", style="green")
    table.add_column("Commit SHA", style="yellow")
    table.add_column("Provenance Class", style="blue")
    table.add_column("License", style="white")

    for r in results:
        table.add_row(
            r.get("source_name", "unknown"),
            r.get("status", "unknown"),
            (r.get("commit_hash") or "n/a")[:10],
            r.get("provenance_class", "unknown"),
            r.get("license_note", "unspecified")[:30],
        )

    console.print(table)


@data_app.command("clean")
def data_clean(
    raw_dir: Path = typer.Option(Path("data/raw"), "--raw-dir", help="Directory containing raw JSON files"),
    clean_dir: Path = typer.Option(Path("data/clean"), "--clean-dir", help="Output directory for clean workflows"),
    manifest: Path = typer.Option(Path("data/manifest.jsonl"), "--manifest", help="Path to output manifest.jsonl"),
    rejects: Path = typer.Option(Path("data/rejects.jsonl"), "--rejects", help="Path to rejects.jsonl"),
    config: Path = typer.Option(Path("configs/sources.yaml"), "--config", "-c", help="Path to sources.yaml"),
) -> None:
    """Validate, deduplicate via canonical hash, and generate manifest.jsonl."""
    console.print("[bold cyan]Cleaning, validating, and deduplicating dataset...[/bold cyan]")
    summary = clean_raw_dataset(
        raw_dir=raw_dir,
        clean_dir=clean_dir,
        rejects_path=rejects,
        manifest_path=manifest,
        config_path=config,
    )

    table = Table(title="Dataset Cleaning Summary", show_header=True, header_style="bold green")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="bold white")

    table.add_row("Total Files Examined", str(summary["total_examined"]))
    table.add_row("Valid Workflow JSONs", str(summary["valid_count"]))
    table.add_row("Rejected Files", str(summary["rejected_count"]))
    table.add_row("Unique Canonical Workflows", str(summary["unique_clean_count"]))
    table.add_row("Exact Duplicate Workflows", str(summary["duplicate_count"]))

    console.print(table)

    if summary["rejection_reasons"]:
        r_table = Table(title="Rejection Reason Breakdown", show_header=True, header_style="bold red")
        r_table.add_column("Reason Code", style="yellow")
        r_table.add_column("Count", style="white")
        for reason, count in summary["rejection_reasons"].items():
            r_table.add_row(reason, str(count))
        console.print(r_table)


@data_app.command("stats")
def data_stats(
    manifest: Path = typer.Option(Path("data/manifest.jsonl"), "--manifest", help="Path to manifest.jsonl"),
    rejects: Path = typer.Option(Path("data/rejects.jsonl"), "--rejects", help="Path to rejects.jsonl"),
    out_dir: Path = typer.Option(Path("data"), "--out-dir", help="Output directory for reports"),
) -> None:
    """Generate Markdown and CSV dataset statistics and threats-to-validity documentation."""
    console.print("[bold cyan]Generating dataset statistics report...[/bold cyan]")
    report_md, report_path = generate_stats_report(manifest_path=manifest, rejects_path=rejects, output_dir=out_dir)
    generate_threats_to_validity()

    console.print(f"[bold green]Report successfully generated at: {report_path}[/bold green]")
    console.print("[bold green]Drafted threats to validity at: docs/threats_to_validity.md[/bold green]")
    console.print("\n" + report_md[:1500] + ("\n... [truncated]" if len(report_md) > 1500 else ""))


@data_app.command("split")
def data_split(
    manifest: Path = typer.Option(Path("data/manifest.jsonl"), "--manifest", help="Path to manifest.jsonl"),
    splits_dir: Path = typer.Option(Path("data/splits"), "--splits-dir", help="Output directory for splits"),
    seed: int = typer.Option(42, "--seed", help="Random seed for reproducible stratified split"),
    force: bool = typer.Option(
        False,
        "--i-know-this-is-the-test-set",
        help="Explicitly bypass the safety freeze on modifying test split",
    ),
) -> None:
    """Create stratified dev/test splits and draw frozen labeling pool."""
    console.print(f"[bold cyan]Creating stratified dataset splits (seed={seed})...[/bold cyan]")
    try:
        res = create_dataset_splits(
            manifest_path=manifest,
            splits_dir=splits_dir,
            seed=seed,
            force_freeze_override=force,
        )
    except FrozenTestSetError as e:
        console.print(f"[bold red]ERROR: {e}[/bold red]")
        raise typer.Exit(code=1)

    table = Table(title="Dataset Stratification Splits", show_header=True, header_style="bold magenta")
    table.add_column("Split Component", style="cyan")
    table.add_column("Count", style="bold white")
    table.add_column("Target File", style="yellow")

    table.add_row("Dev Split (Workflows)", str(res["dev_count"]), res["dev_file"])
    table.add_row("Test Split (FROZEN)", str(res["test_count"]), res["test_file"])
    table.add_row("Labeling Pool (Total)", str(res["labeling_pool_total"]), res["pool_file"])
    table.add_row(" - Dev Pool Sample", str(res["labeling_pool_dev"]), "")
    table.add_row(" - Test Pool Sample", str(res["labeling_pool_test"]), "")

    console.print(table)


@data_app.command("import-issue")
def data_import_issue(
    file: Path = typer.Option(..., "--file", "-f", help="Path to workflow JSON file for defect report"),
    source_url: str = typer.Option(..., "--url", "-u", help="URL of community forum thread or issue tracker"),
    description: str = typer.Option(..., "--desc", "-d", help="Short description of the reported problem"),
    defect_class: str = typer.Option(..., "--class", "-c", help="Taxonomy defect class ID (e.g., D01-D12)"),
    node_name: Optional[str] = typer.Option(None, "--node", "-n", help="Flagged node name"),
) -> None:
    """Manually import real-world defect report under 'forum_reported' provenance."""
    if not file.is_file():
        console.print(f"[bold red]File not found: {file}[/bold red]")
        raise typer.Exit(code=1)

    rec = import_issue_workflow(
        raw_content=file.read_text(encoding="utf-8"),
        source_url=source_url,
        description=description,
        defect_class=defect_class,
        node_name=node_name,
    )
    console.print(f"[bold green]Successfully imported real-world issue {rec.workflow_hash[:12]} as 'forum_reported'![/bold green]")
    console.print(f"Stored in: data/issues/{rec.workflow_hash}.json and manifest updated.")


@data_app.command("mutate")
def data_mutate(
    num_mutants: int = typer.Option(30, "--num", "-n", help="Number of synthetic defect mutants to generate"),
    seed: int = typer.Option(42, "--seed", help="Random seed for reproducible mutation generation"),
    clean_dir: Path = typer.Option(Path("data/clean"), "--clean-dir", help="Directory of clean seed workflows"),
    synthetic_dir: Path = typer.Option(Path("data/synthetic"), "--out-dir", help="Output directory for synthetic mutants"),
) -> None:
    """Generate synthetic defect mutants with known ground truth into data/synthetic/."""
    console.print(f"[bold cyan]Injecting {num_mutants} synthetic defects into clean workflow seeds...[/bold cyan]")
    records = generate_synthetic_corpus(
        clean_dir=clean_dir,
        synthetic_dir=synthetic_dir,
        num_mutants=num_mutants,
        seed=seed,
    )
    table = Table(title="Synthetic Mutation Corpus Generated", show_header=True, header_style="bold green")
    table.add_column("Mutant ID", style="cyan")
    table.add_column("Defect Class", style="yellow")
    table.add_column("Operator", style="white")
    table.add_column("Target Node", style="magenta")

    for r in records[:10]:
        table.add_row(r.mutant_id, r.defect_class, r.mutation_operator, r.mutated_node_name)
    console.print(table)
    if len(records) > 10:
        console.print(f"... and {len(records) - 10} more mutants logged in data/synthetic/mutations.jsonl")


@label_app.callback(invoke_without_command=True)
def label_session_cmd(
    ctx: typer.Context,
    annotator: str = typer.Option("annotator1", "--annotator", "-a", help="Annotator username or ID"),
    split: str = typer.Option("dev", "--split", "-s", help="Dataset split to label ('dev' | 'test'). Defaults to 'dev'."),
    pool: Path = typer.Option(Path("data/splits/labeling_pool.json"), "--pool", help="Path to labeling_pool.json"),
    reannotate_sample: Optional[str] = typer.Option(
        None,
        "--reannotate-sample",
        help="Re-annotate a percentage sample (e.g. '15%') to measure intra-rater agreement",
    ),
    force_test: bool = typer.Option(
        False,
        "--i-know-this-is-the-test-set",
        help="Explicitly override safety guard to access the frozen test split",
    ),
) -> None:
    """Launch interactive terminal labeling UI for manual ground-truth annotation."""
    if ctx.invoked_subcommand is not None:
        return

    sample_ratio = None
    if reannotate_sample:
        raw_val = reannotate_sample.replace("%", "").strip()
        sample_ratio = float(raw_val) / 100.0

    try:
        session = LabelingSession(
            annotator_id=annotator,
            pool_path=pool,
            reannotate_sample=sample_ratio,
            split=split,
            allow_test_set=force_test,
        )
        session.run_interactive()
    except (PermissionError, ValueError) as e:
        console.print(f"[bold red]ERROR: {e}[/bold red]")
        raise typer.Exit(code=1)


@label_app.command("candidates")
def label_candidates_cmd(
    candidates_file: Path = typer.Option(
        Path("data/labeled/taxonomy_candidates.jsonl"),
        "--file",
        "-f",
        help="Path to taxonomy_candidates.jsonl",
    ),
) -> None:
    """Review and group emerging defect observations logged during open coding."""
    console.print("[bold cyan]Analyzing open-coding taxonomy candidates...[/bold cyan]")
    review_taxonomy_candidates(candidates_file)


@label_app.command("agreement")
def label_agreement_cmd(
    annotator1: str = typer.Option("annotator1", "--a1", help="First annotator identifier"),
    annotator2: str = typer.Option("annotator2", "--a2", help="Second annotator identifier"),
    labeled_dir: Path = typer.Option(Path("data/labeled"), "--labeled-dir", help="Root directory of annotations"),
) -> None:
    """Compute Cohen's Kappa agreement metrics and export conflicting workflows for adjudication."""
    console.print(f"[bold cyan]Computing inter-rater agreement between '{annotator1}' and '{annotator2}'...[/bold cyan]")
    metrics = compute_agreement(annotator1, annotator2, labeled_base_dir=labeled_dir)

    if metrics.get("common_workflow_count", 0) == 0:
        console.print("[yellow]No overlapping workflows found between the two annotators to compute agreement.[/yellow]")
        return

    console.print(f"[bold]Overlapping Workflows:[/bold] {metrics['common_workflow_count']}")
    console.print(f"[bold]Exact Match Ratio:[/bold] {metrics['exact_match_ratio']*100:.1f}% ({metrics['exact_match_count']}/{metrics['common_workflow_count']})")
    console.print(f"[bold green]Macro Cohen's Kappa:[/bold green] {metrics['macro_cohen_kappa']:.4f}")

    table = Table(title="Cohen's Kappa Per Defect Class", show_header=True, header_style="bold magenta")
    table.add_column("Defect Class", style="cyan")
    table.add_column("Cohen's Kappa", style="bold white")

    for d_class, score in metrics.get("kappa_per_class", {}).items():
        score_str = f"{score:.4f}" if score is not None else "n/a (no occurrences)"
        table.add_row(d_class, score_str)
    console.print(table)

    disagreements = metrics.get("disagreements", [])
    if disagreements:
        export_disagreements_for_adjudication(disagreements)
        console.print(f"[yellow]Exported {len(disagreements)} disagreement cases to: data/labeled/adjudicated/disagreements.jsonl[/yellow]")
    else:
        console.print("[bold green]Zero disagreements detected! Complete consensus.[/bold green]")


@app.command("scan")
def scan_cmd(
    target: Path = typer.Argument(..., help="Path to a workflow JSON file or directory to scan"),
    format: str = typer.Option("table", "--format", "-f", help="Output format: 'table', 'json', 'sarif'"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="File to write findings report into"),
    rules: Optional[List[str]] = typer.Option(None, "--rule", "-r", help="Specific rule IDs to execute (e.g. -r D01 -r D02)"),
    dataflow: bool = typer.Option(False, "--dataflow", "-d", help="Enable deep dataflow taint propagation analysis"),
) -> None:
    """Execute FlowLint static analysis rules (D01-D12) on target workflow file or directory."""
    from flowlint.models import findings_to_sarif
    from flowlint.parser.parser import load_and_build_graph
    from flowlint.rules.engine import RuleEngine

    engine = RuleEngine()
    if rules:
        filtered_rules = [r for r in engine.rules if r.id.upper() in [x.upper() for x in rules]]
        engine = RuleEngine(rules=filtered_rules)

    if not target.exists():
        console.print(f"[bold red]Target path does not exist: {target}[/bold red]")
        raise typer.Exit(code=1)

    target_files = [target] if target.is_file() else sorted(list(target.rglob("*.json")))
    all_findings = []

    for fpath in target_files:
        try:
            workflow, graph = load_and_build_graph(fpath)
            findings = engine.run(workflow, graph, include_dataflow=dataflow)
            all_findings.extend(findings)
        except Exception as e:
            console.print(f"[dim yellow]Skipped {fpath.name}: {e}[/dim yellow]")

    # Output formatting
    fmt = format.lower().strip()
    if fmt == "sarif":
        sarif_data = findings_to_sarif(all_findings, workflow_path=str(target))
        serialized = json.dumps(sarif_data, indent=2)
        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(serialized, encoding="utf-8")
            console.print(f"[bold green]Saved SARIF report to {output}[/bold green]")
        else:
            console.print(serialized)
        return

    if fmt == "json":
        json_data = [f.to_dict() for f in all_findings]
        serialized = json.dumps(json_data, indent=2)
        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(serialized, encoding="utf-8")
            console.print(f"[bold green]Saved JSON findings to {output}[/bold green]")
        else:
            console.print(serialized)
        return

    # Default table format
    table = Table(
        title=f"FlowLint Static Analysis Findings ({len(all_findings)} issues across {len(target_files)} files)",
        show_header=True,
        header_style="bold magenta",
    )
    table.add_column("Rule", style="bold cyan", width=6)
    table.add_column("Severity", style="bold", width=10)
    table.add_column("Node Name", style="white", width=22)
    table.add_column("Message", style="yellow")
    table.add_column("Location Pointer", style="dim", width=25)

    for f in all_findings:
        sev_color = "red" if f.severity in ("CRITICAL", "HIGH") else ("yellow" if f.severity == "MEDIUM" else "blue")
        table.add_row(
            f.rule_id,
            f"[{sev_color}]{f.severity.value}[/{sev_color}]",
            f.node_name[:22],
            f.message,
            f.location_path,
        )

    console.print(table)
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps([f.to_dict() for f in all_findings], indent=2), encoding="utf-8")
        console.print(f"[bold green]Findings saved to {output}[/bold green]")


@app.command("dataflow")
def dataflow_cmd(
    target: Path = typer.Argument(..., help="Path to workflow JSON file to analyze"),
    format: str = typer.Option("table", "--format", "-f", help="Output format: 'table', 'json', 'sarif'"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="File to write report into"),
    include_sanitized: bool = typer.Option(False, "--include-sanitized", help="Include neutralized/sanitized chains"),
) -> None:
    """Analyze data-flow and taint propagation paths from sources to sinks."""
    from flowlint.dataflow.engine import DataFlowEngine
    from flowlint.models import findings_to_sarif
    from flowlint.parser.parser import load_and_build_graph

    if not target.exists():
        console.print(f"[bold red]Target path does not exist: {target}[/bold red]")
        raise typer.Exit(code=1)

    try:
        workflow, graph = load_and_build_graph(target)
    except Exception as e:
        console.print(f"[bold red]Failed to load workflow: {e}[/bold red]")
        raise typer.Exit(code=1)

    engine = DataFlowEngine()
    chains = engine.analyze(workflow, graph)

    if not include_sanitized:
        display_chains = [c for c in chains if not c.is_sanitized]
    else:
        display_chains = chains

    fmt = format.lower().strip()
    if fmt == "sarif":
        findings = [c.to_finding() for c in display_chains if not c.is_sanitized]
        sarif_data = findings_to_sarif(findings, workflow_path=str(target))
        serialized = json.dumps(sarif_data, indent=2)
        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(serialized, encoding="utf-8")
            console.print(f"[bold green]Saved SARIF report to {output}[/bold green]")
        else:
            console.print(serialized)
        return

    if fmt == "json":
        json_data = [c.model_dump() for c in display_chains]
        serialized = json.dumps(json_data, indent=2)
        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(serialized, encoding="utf-8")
            console.print(f"[bold green]Saved JSON report to {output}[/bold green]")
        else:
            console.print(serialized)
        return

    table = Table(
        title=f"FlowLint Taint Propagation Analysis ({len(display_chains)} flow paths in {target.name})",
        show_header=True,
        header_style="bold magenta",
    )
    table.add_column("Taint Type", style="bold cyan", width=16)
    table.add_column("Source", style="white", width=20)
    table.add_column("Sink", style="yellow", width=20)
    table.add_column("Status", width=14)
    table.add_column("Propagation Path", style="dim")

    for c in display_chains:
        status = "[bold green]SANITIZED[/bold green]" if c.is_sanitized else "[bold red]UNSANITIZED[/bold red]"
        path_str = " -> ".join(c.path) if c.path else f"{c.source.node_name} ~> {c.sink.node_name}"
        table.add_row(
            c.taint_type.value,
            c.source.node_name[:20],
            c.sink.node_name[:20],
            status,
            path_str,
        )

    console.print(table)
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps([c.model_dump() for c in display_chains], indent=2), encoding="utf-8")
        console.print(f"[bold green]Taint report saved to {output}[/bold green]")


@eval_app.command("run")
def eval_run(
    split: str = typer.Option("dev", "--split", "-s", help="Workflow split to evaluate ('dev', 'labeling_pool', 'test')"),
    max_real: int = typer.Option(200, "--max-real", help="Maximum real workflows to sample"),
    output_md: Path = typer.Option(Path("docs/evaluation_results.md"), "--output-md", help="Path to export Markdown report"),
    output_json: Path = typer.Option(Path("data/eval_summary.json"), "--output-json", help="Path to export JSON report"),
    confirm_test_set: bool = typer.Option(False, "--i-know-this-is-the-test-set", help="Acknowledge evaluation on frozen test set"),
) -> None:
    """Execute complete academic evaluation (synthetic benchmark, real-world prevalence, ablation)."""
    from flowlint.eval.runner import EvaluationRunner

    console.print("[bold cyan]Starting FlowLint academic evaluation suite...[/bold cyan]")
    runner = EvaluationRunner()

    try:
        results = runner.run_full_evaluation(
            split_name=split,
            max_real_workflows=max_real,
            confirm_test_set=confirm_test_set,
            output_markdown=output_md,
            output_json=output_json,
        )
    except Exception as e:
        console.print(f"[bold red]Evaluation failed: {e}[/bold red]")
        raise typer.Exit(code=1)

    # 1. Synthetic Comparison Table
    syn_bench = results["synthetic_benchmarks"]
    syn_table = Table(title="Synthetic Mutation Benchmark Comparison", show_header=True, header_style="bold magenta")
    syn_table.add_column("Tool / System", style="bold cyan")
    syn_table.add_column("Mutants", style="white")
    syn_table.add_column("Detected", style="green")
    syn_table.add_column("Recall", style="bold yellow")
    syn_table.add_column("Precision", style="bold blue")
    syn_table.add_column("F1 Score", style="bold green")
    syn_table.add_column("95% CI (F1)", style="dim")

    for tool_key in ("flowlint", "valn8n", "naive_regex"):
        t_data = syn_bench.get(tool_key, {})
        m = t_data.get("overall_metrics", {})
        ci_f1 = m.get("ci_f1")
        ci_str = f"[{ci_f1['lower']:.3f}, {ci_f1['upper']:.3f}]" if ci_f1 else "n/a"
        syn_table.add_row(
            t_data.get("tool_name", tool_key),
            str(t_data.get("total_mutants", 0)),
            str(t_data.get("total_detected", 0)),
            f"{m.get('recall', 0):.1%}",
            f"{m.get('precision', 0):.1%}",
            f"{m.get('f1', 0):.3f}",
            ci_str,
        )

    console.print(syn_table)

    # 2. Real World Prevalence Table
    real_data = results["real_world_prevalence"]
    real_table = Table(title=f"Real-World Defect Prevalence (Split: {split})", show_header=True, header_style="bold green")
    real_table.add_column("Provenance Class", style="cyan")
    real_table.add_column("Workflows", style="white")
    real_table.add_column("Flawed Workflows", style="yellow")
    real_table.add_column("Total Findings", style="bold red")
    real_table.add_column("Findings / Wf", style="magenta")

    for prov_cls, pinfo in real_data.get("per_provenance", {}).items():
        real_table.add_row(
            prov_cls,
            str(pinfo.get("workflow_count", 0)),
            str(pinfo.get("flawed_workflow_count", 0)),
            str(pinfo.get("total_findings", 0)),
            f"{pinfo.get('findings_per_workflow', 0):.2f}",
        )

    console.print(real_table)
    console.print(f"[bold green]Saved academic report to {output_md}[/bold green]")
    console.print(f"[bold green]Saved JSON summary to {output_json}[/bold green]")


@eval_app.command("synthetic")
def eval_synthetic(
    tool: str = typer.Option("flowlint", "--tool", "-t", help="Tool to evaluate: 'flowlint', 'valn8n', 'naive_regex'"),
    include_dataflow: bool = typer.Option(True, "--dataflow", help="Enable dataflow taint analysis for FlowLint"),
) -> None:
    """Evaluate detection capability against the synthetic mutation benchmark."""
    from flowlint.eval.baselines.naive_regex import NaiveRegexAdapter
    from flowlint.eval.baselines.valn8n import ValN8nAdapter
    from flowlint.eval.synthetic import evaluate_synthetic_corpus
    from flowlint.rules.engine import RuleEngine

    tool_lower = tool.lower().strip()
    if tool_lower == "flowlint":
        analyzer = RuleEngine()
    elif tool_lower == "valn8n":
        analyzer = ValN8nAdapter()
    elif tool_lower == "naive_regex":
        analyzer = NaiveRegexAdapter()
    else:
        console.print(f"[bold red]Unknown tool: {tool}. Choose from flowlint, valn8n, naive_regex[/bold red]")
        raise typer.Exit(code=1)

    result = evaluate_synthetic_corpus(analyzer=analyzer, include_dataflow=include_dataflow)

    table = Table(title=f"Synthetic Benchmark Results: {result.tool_name}", show_header=True, header_style="bold magenta")
    table.add_column("Defect Class", style="bold cyan")
    table.add_column("Injected Mutants", style="white")
    table.add_column("Detected", style="green")
    table.add_column("Recall", style="bold yellow")

    for dc, dc_res in sorted(result.per_defect_class.items()):
        table.add_row(
            dc,
            str(dc_res.total_ground_truth),
            str(dc_res.detected_count),
            f"{dc_res.metrics.recall:.1%}",
        )

    console.print(table)
    ci_f1 = result.overall_metrics.ci_f1.formatted() if result.overall_metrics.ci_f1 else "n/a"
    console.print(
        f"[bold]Overall Performance:[/bold] Recall: [bold yellow]{result.overall_metrics.recall:.1%}[/bold yellow] | "
        f"Precision: [bold blue]{result.overall_metrics.precision:.1%}[/bold blue] | "
        f"F1: [bold green]{result.overall_metrics.f1:.3f}[/bold green] (95% CI: `{ci_f1}`)"
    )


@eval_app.command("ablation")
def eval_ablation(
    split: str = typer.Option("dev", "--split", "-s", help="Workflow split to evaluate"),
    max_real: int = typer.Option(200, "--max-real", help="Maximum real workflows to sample"),
) -> None:
    """Run ablation study comparing Rules-Only vs Rules+DataFlow configurations."""
    from flowlint.eval.ablation import run_ablation_study

    console.print("[bold cyan]Running FlowLint ablation study...[/bold cyan]")
    res = run_ablation_study(split_name=split, max_real_workflows=max_real)

    table = Table(title="Ablation Comparison: Rules-Only vs Rules+DataFlow", show_header=True, header_style="bold magenta")
    table.add_column("Metric / Defect Class", style="bold cyan")
    table.add_column("Rules-Only", style="yellow")
    table.add_column("Rules + DataFlow", style="bold green")

    table.add_row("Synthetic Recall", f"{res.synthetic_recall_a:.1%}", f"{res.synthetic_recall_b:.1%}")
    table.add_row("Synthetic F1", f"{res.synthetic_f1_a:.3f}", f"{res.synthetic_f1_b:.3f}")
    table.add_row("Real Findings Total", str(res.real_findings_count_a), str(res.real_findings_count_b))
    table.add_row("D07 (Unguarded LLM Action)", str(res.d07_findings_a), str(res.d07_findings_b))
    table.add_row("D08 (Sensitive Data Flow)", str(res.d08_findings_a), str(res.d08_findings_b))

    console.print(table)
    console.print("\n[bold]Key Observations:[/bold]")
    for obs in res.key_observations:
        console.print(f"  • {obs}")


@app.command("repair")
def repair_cmd(
    target: Path = typer.Argument(..., help="Path to workflow JSON file to repair"),
    rule: Optional[str] = typer.Option(None, "--rule", "-r", help="Specific rule ID to fix (e.g. D01)"),
    fixer: str = typer.Option("deterministic", "--fixer", help="Fixer backend: 'deterministic' or 'ollama'"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Path to save repaired workflow JSON"),
    max_retries: int = typer.Option(3, "--max-retries", help="Maximum repair retry attempts"),
    audit: bool = typer.Option(True, "--audit/--no-audit", help="Record session in data/repair_audit.jsonl"),
) -> None:
    """Repair detected static analysis defects using RFC 6902 JSON Patch verification loop."""
    from flowlint.parser.parser import load_and_build_graph
    from flowlint.repair.deterministic import DeterministicFixer
    from flowlint.repair.loop import RepairLoop
    from flowlint.repair.ollama_client import OllamaFixer
    from flowlint.rules.engine import RuleEngine

    if not target.exists():
        console.print(f"[bold red]Target workflow file does not exist: {target}[/bold red]")
        raise typer.Exit(code=1)

    try:
        raw_json = json.loads(target.read_text(encoding="utf-8"))
        workflow, graph = load_and_build_graph(target)
    except Exception as e:
        console.print(f"[bold red]Failed to load target workflow: {e}[/bold red]")
        raise typer.Exit(code=1)

    engine = RuleEngine()
    findings = engine.run(workflow, graph, include_dataflow=True)

    if not findings:
        console.print("[bold green]Zero defects detected in workflow. Nothing to repair![/bold green]")
        return

    if rule:
        target_findings = [f for f in findings if f.rule_id.upper() == rule.upper()]
    else:
        target_findings = findings

    if not target_findings:
        console.print(f"[yellow]No defects matching rule {rule} detected.[/yellow]")
        return

    fixer_inst = OllamaFixer() if fixer.lower() == "ollama" else DeterministicFixer()
    repair_loop = RepairLoop(engine=engine, max_retries=max_retries)

    console.print(f"[bold cyan]Repairing {len(target_findings)} finding(s) in {target.name} using {fixer_inst.name}...[/bold cyan]")

    current_dict = copy.deepcopy(raw_json)
    results = []
    fixed_count = 0

    for f in target_findings:
        res = repair_loop.repair_workflow(
            workflow_dict=current_dict,
            target_finding=f,
            fixer=fixer_inst,
            audit=audit,
        )
        results.append(res)
        if res.is_success and res.repaired_workflow:
            current_dict = res.repaired_workflow
            fixed_count += 1

    table = Table(
        title=f"Repair Summary: {target.name} ({fixed_count}/{len(target_findings)} fixed)",
        show_header=True,
        header_style="bold magenta",
    )
    table.add_column("Rule", style="bold cyan", width=6)
    table.add_column("Target Node", style="white", width=24)
    table.add_column("Status", width=12)
    table.add_column("Attempts", width=10)
    table.add_column("Applied Operations", style="dim")

    for res in results:
        status_str = "[bold green]FIXED[/bold green]" if res.is_success else "[bold red]FAILED[/bold red]"
        ops_str = f"{len(res.applied_patch)} op(s)" if res.is_success else "none"
        table.add_row(
            res.target_rule_id,
            res.target_node_name[:24],
            status_str,
            str(len(res.attempts)),
            ops_str,
        )

    console.print(table)

    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(current_dict, indent=2), encoding="utf-8")
        console.print(f"[bold green]Saved repaired workflow to {output}[/bold green]")


@app.command("ui")
def start_ui(
    host: str = typer.Option("127.0.0.1", "--host", "-h", help="Host interface to bind the web server"),
    port: int = typer.Option(8000, "--port", "-p", help="Port to listen on"),
    open_browser: bool = typer.Option(True, "--open/--no-open", help="Automatically open browser on start"),
) -> None:
    """Launch the interactive FlowLint web dashboard."""
    import threading
    import time
    import webbrowser
    import uvicorn
    from flowlint.web.app import app as fastapi_app

    url = f"http://{host}:{port}"
    console.print(f"[bold green]Starting FlowLint Interactive UI at[/bold green] [bold cyan]{url}[/bold cyan]")
    if open_browser:
        def _open():
            time.sleep(1.0)
            webbrowser.open(url)
        threading.Thread(target=_open, daemon=True).start()

    uvicorn.run(fastapi_app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    app()


