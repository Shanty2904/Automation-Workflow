"""Terminal UI for single-workflow manual labeling using Rich.

Presents workflows from labeling_pool.json one at a time.
Crucially: Analyzer findings are HIDDEN BY DEFAULT to prevent anchoring bias,
and can be toggled interactively with [f].
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
import random
from typing import Any, Dict, List, Optional
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

from flowlint.label.models import (
    DefectAnnotation,
    TaxonomyCandidate,
    WorkflowAnnotation,
    load_taxonomy,
)
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.parser import parse_workflow_file

console = Console()


class LabelingSession:
    """Manages an interactive terminal labeling session for an annotator."""

    def __init__(
        self,
        annotator_id: str,
        pool_path: Path = Path("data/splits/labeling_pool.json"),
        labeled_dir: Path = Path("data/labeled"),
        taxonomy_path: Optional[Path] = None,
        reannotate_sample: Optional[float] = None,
        split: str = "dev",
        allow_test_set: bool = False,
    ) -> None:
        self.annotator_id = annotator_id
        self.pool_path = pool_path
        self.labeled_dir = labeled_dir
        self.taxonomy = load_taxonomy(taxonomy_path)
        self.reannotate_sample = reannotate_sample
        self.split = split.lower().strip()
        self.allow_test_set = allow_test_set

        if self.split not in ("dev", "test"):
            raise ValueError(f"Invalid split '{self.split}'. Must be 'dev' or 'test'.")

        if self.split == "test" and not self.allow_test_set:
            raise PermissionError(
                "Access to the frozen TEST split is guarded. "
                "During rule development you must label against the 'dev' split. "
                "To explicitly inspect or label the test split, pass '--i-know-this-is-the-test-set'."
            )

        self.annotator_store = self.labeled_dir / annotator_id
        self.annotator_store.mkdir(parents=True, exist_ok=True)

    def get_workflows_to_label(self) -> List[Dict[str, Any]]:
        """Determine queue of workflows, accounting for completed annotations or re-annotation sampling."""
        if not self.pool_path.is_file():
            raise FileNotFoundError(f"Labeling pool not found at {self.pool_path}. Run 'flowlint data split' first.")

        pool_entries: List[Dict[str, Any]] = json.loads(self.pool_path.read_text(encoding="utf-8"))
        already_labeled = {p.stem for p in self.annotator_store.glob("*.json")}

        # Filter strictly by selected split (dev vs test)
        split_pool = [e for e in pool_entries if e.get("split", "dev") == self.split]

        if self.reannotate_sample is not None:
            # Re-annotation mode for intra-rater agreement: sample a fraction of already labeled workflows
            labeled_pool = [e for e in split_pool if e["workflow_hash"] in already_labeled]
            if not labeled_pool:
                console.print(f"[yellow]No previously labeled '{self.split}' workflows available for re-annotation sampling.[/yellow]")
                return []
            k = max(1, int(len(labeled_pool) * self.reannotate_sample))
            sampled = random.sample(labeled_pool, k)
            console.print(f"[bold cyan]Selected {len(sampled)} workflows ({self.reannotate_sample*100:.0f}%) for intra-rater re-annotation ({self.split} split).[/bold cyan]")
            return sampled

        # Normal mode: resume from unlabeled workflows in this split
        remaining = [e for e in split_pool if e["workflow_hash"] not in already_labeled]
        return remaining

    def render_workflow(
        self,
        entry: Dict[str, Any],
        show_findings: bool = False,
        findings_preview: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        """Render workflow structure, nodes, and parameters cleanly in the terminal."""
        wf_path = Path(entry["clean_path"])
        if not wf_path.is_file():
            console.print(f"[red]Workflow file not found: {wf_path}[/red]")
            return

        workflow = parse_workflow_file(wf_path)
        graph = WorkflowGraph(workflow)

        header_info = (
            f"[bold cyan]Workflow Hash:[/bold cyan] {entry['workflow_hash']}\n"
            f"[bold cyan]Dataset Split:[/bold cyan] [magenta]{entry.get('split', 'dev').upper()}[/magenta]  |  "
            f"[bold cyan]Provenance Class:[/bold cyan] [blue]{entry.get('provenance_class', 'unknown')}[/blue]  |  "
            f"[bold cyan]Nodes:[/bold cyan] {len(workflow.nodes)}  |  "
            f"[bold cyan]Triggers:[/bold cyan] {', '.join(graph.triggers) or 'None'}\n"
            f"[bold cyan]Global Error Handler:[/bold cyan] {'YES' if workflow.has_global_error_handler else 'NO'}"
        )
        console.print(Panel(header_info, title=f"Workflow Under Review ({self.split.upper()} split)", border_style="cyan"))

        # Node table
        node_table = Table(title="Nodes Summary", show_header=True, header_style="bold magenta")
        node_table.add_column("#", style="dim", width=4)
        node_table.add_column("Node Name", style="bold white")
        node_table.add_column("Type", style="green")
        node_table.add_column("Category", style="yellow")
        node_table.add_column("Retry/Error Config", style="cyan")

        for idx, node in enumerate(workflow.nodes):
            cat = graph.graph.nodes[node.name]["category"].value
            err_status = []
            if node.retry_on_fail:
                err_status.append(f"retry({node.max_tries or 'inf'})")
            if node.on_error:
                err_status.append(f"onError:{node.on_error}")
            if node.continue_on_fail:
                err_status.append("continueOnFail")
            if not err_status:
                err_status.append("none")

            node_table.add_row(
                str(idx + 1),
                node.name[:25],
                node.type.replace("n8n-nodes-base.", "").replace("@n8n/n8n-nodes-langchain.", "ai.")[:30],
                cat,
                ", ".join(err_status),
            )
        console.print(node_table)

        # Expressions summary
        expr_deps = graph.get_expression_dependencies()
        if expr_deps:
            exp_table = Table(title="Cross-Node Expression References", show_header=True, header_style="bold yellow")
            exp_table.add_column("Referencing Node", style="white")
            exp_table.add_column("Referenced Nodes", style="magenta")
            for ref_src, targets in expr_deps.items():
                exp_table.add_row(ref_src, ", ".join(targets))
            console.print(exp_table)

        # Static analyzer findings (HIDDEN BY DEFAULT)
        if show_findings and findings_preview:
            f_table = Table(title="[bold red]Analyzer Findings (Anchoring Warning)[/bold red]", border_style="red")
            f_table.add_column("Rule", style="red")
            f_table.add_column("Node", style="yellow")
            f_table.add_column("Message", style="white")
            for f in findings_preview:
                f_table.add_row(f.get("rule_id", ""), f.get("node_name", ""), f.get("message", ""))
            console.print(f_table)
        elif not show_findings:
            console.print("[dim italic]Static analyzer findings hidden to avoid anchoring bias. Press 'f' to toggle.[/dim italic]")

    def run_interactive(self) -> None:
        """Run the interactive labeling loop with start/stop duration auditing."""
        queue = self.get_workflows_to_label()
        if not queue:
            console.print(f"[bold green]All workflows in the '{self.split}' labeling pool have been annotated! Session complete.[/bold green]")
            return

        console.print(f"[bold green]Starting labeling session for annotator '{self.annotator_id}' (split: {self.split}). Queue: {len(queue)} workflows[/bold green]\n")

        for cur_idx, item in enumerate(queue):
            show_findings = False
            current_annotations: List[DefectAnnotation] = []
            review_start_time = datetime.now(timezone.utc)

            while True:
                console.clear()
                console.print(f"[bold]Workflow {cur_idx + 1} of {len(queue)} (Split: {self.split.upper()})[/bold]")
                self.render_workflow(item, show_findings=show_findings)

                if current_annotations:
                    console.print("\n[bold yellow]Current Defect Annotations for this workflow:[/bold yellow]")
                    for i, a in enumerate(current_annotations):
                        console.print(f"  {i+1}. [{a.defect_class}] on [bold]{a.node_name}[/bold]: {a.note}")

                console.print("\n[bold cyan]Actions:[/bold cyan]")
                console.print("  [bold green][a][/bold green] Add Defect Annotation")
                console.print("  [bold magenta][c][/bold magenta] Log New Defect Candidate (Open Coding)")
                console.print("  [bold blue][d][/bold blue] Mark Defect-Free & Next")
                console.print("  [bold yellow][f][/bold yellow] Toggle Analyzer Findings")
                console.print("  [bold white][s][/bold white] Save & Next Workflow")
                console.print("  [bold red][q][/bold red] Quit Session")

                action = Prompt.ask("Choose action", choices=["a", "c", "d", "f", "s", "q"], default="s").lower()

                if action == "f":
                    show_findings = not show_findings
                    continue

                if action == "a":
                    tax_choices = [d.id for d in self.taxonomy.defects]
                    defect_id = Prompt.ask(
                        "Enter Defect Class ID (e.g. D01-D12, OTHER)",
                        choices=tax_choices,
                        default="D01",
                    )
                    node_name = Prompt.ask("Target Node Name")
                    note = Prompt.ask("Observation / rationale note", default="")
                    current_annotations.append(
                        DefectAnnotation(defect_class=defect_id, node_name=node_name, note=note)
                    )
                    continue

                if action == "c":
                    node_name = Prompt.ask("Node Name")
                    note = Prompt.ask("Describe the uncatalogued defect pattern observed")
                    cand = TaxonomyCandidate(
                        workflow_hash=item["workflow_hash"],
                        annotator_id=self.annotator_id,
                        node_name=node_name,
                        free_text_note=note,
                    )
                    cand.append_to_log()
                    console.print("[green]Saved to data/labeled/taxonomy_candidates.jsonl![/green]")
                    Prompt.ask("Press Enter to continue")
                    continue

                now_time = datetime.now(timezone.utc)
                duration_sec = round((now_time - review_start_time).total_seconds(), 2)

                if action == "d":
                    ann = WorkflowAnnotation(
                        annotator_id=self.annotator_id,
                        workflow_hash=item["workflow_hash"],
                        taxonomy_version=self.taxonomy.version,
                        annotations=[],
                        is_defect_free=True,
                        started_at=review_start_time.isoformat(),
                        completed_at=now_time.isoformat(),
                        duration_seconds=duration_sec,
                    )
                    ann.save_to_file(self.labeled_dir)
                    break

                if action == "s":
                    ann = WorkflowAnnotation(
                        annotator_id=self.annotator_id,
                        workflow_hash=item["workflow_hash"],
                        taxonomy_version=self.taxonomy.version,
                        annotations=current_annotations,
                        is_defect_free=(len(current_annotations) == 0),
                        started_at=review_start_time.isoformat(),
                        completed_at=now_time.isoformat(),
                        duration_seconds=duration_sec,
                    )
                    ann.save_to_file(self.labeled_dir)
                    break

                if action == "q":
                    if current_annotations:
                        if Confirm.ask("Save current workflow annotations before quitting?"):
                            ann = WorkflowAnnotation(
                                annotator_id=self.annotator_id,
                                workflow_hash=item["workflow_hash"],
                                taxonomy_version=self.taxonomy.version,
                                annotations=current_annotations,
                                is_defect_free=(len(current_annotations) == 0),
                                started_at=review_start_time.isoformat(),
                                completed_at=now_time.isoformat(),
                                duration_seconds=duration_sec,
                            )
                            ann.save_to_file(self.labeled_dir)
                    console.print("[bold yellow]Labeling session suspended. Progress is saved.[/bold yellow]")
                    return


def review_taxonomy_candidates(
    candidates_path: Path = Path("data/labeled/taxonomy_candidates.jsonl"),
) -> None:
    """Read and group open-coding taxonomy candidates with counts and sample notes."""
    if not candidates_path.is_file():
        console.print(f"[yellow]No candidate log found at {candidates_path}. Log candidates during labeling with [c].[/yellow]")
        return

    records = []
    with candidates_path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))

    if not records:
        console.print("[yellow]No candidates logged yet.[/yellow]")
        return

    # Group by normalized note
    grouped = defaultdict(list)
    for r in records:
        note_key = r.get("free_text_note", "").strip().lower()
        grouped[note_key].append(r)

    table = Table(title=f"Taxonomy Candidate Observations ({len(records)} total)", show_header=True, header_style="bold magenta")
    table.add_column("Count", style="cyan", width=8)
    table.add_column("Observed Pattern / Rationale", style="bold white")
    table.add_column("Target Nodes Sample", style="yellow")
    table.add_column("Annotators", style="blue")

    # Sort by frequency descending
    for note, items in sorted(grouped.items(), key=lambda x: len(x[1]), reverse=True):
        count_str = str(len(items))
        sample_nodes = ", ".join(list({it.get("node_name", "unknown") for it in items})[:3])
        annotators = ", ".join(list({it.get("annotator_id", "unknown") for it in items}))
        display_note = items[0].get("free_text_note", note)
        table.add_row(count_str, display_note, sample_nodes, annotators)

    console.print(table)
