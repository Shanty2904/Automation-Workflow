"""Dataset statistics reporting and threats to validity document generator.

Produces Markdown + CSV reports including:
- Provenance class distribution
- Rejection reason breakdown
- Cross-repo overlap matrix
- Workflow structural distributions (nodes, edges)
- AI, Code, Webhook prevalence
- Near-duplicate clusters via structural fingerprinting
- Auto-drafts docs/threats_to_validity.md
"""

from __future__ import annotations

from collections import Counter, defaultdict
import json
from pathlib import Path
from typing import Any, Dict, List, Optional
import pandas as pd

from flowlint.data.manifest import ManifestRecord, load_manifest


def compute_dataset_statistics(
    manifest_path: Path = Path("data/manifest.jsonl"),
    rejects_path: Path = Path("data/rejects.jsonl"),
) -> Dict[str, Any]:
    """Compute comprehensive academic dataset statistics from manifest and rejects logs."""
    records = load_manifest(manifest_path)
    if not records:
        return {"error": "Manifest is empty or missing."}

    total_clean = len(records)
    prov_counts = Counter(r.provenance_class for r in records)
    source_counts = Counter(r.source_name for r in records)

    # Rejection counts
    reject_counts = Counter()
    if rejects_path.is_file():
        with rejects_path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    rec = json.loads(line)
                    reject_counts[rec.get("reason_code", "unknown")] += 1

    # Cross-repo overlap matrix
    # Sources present
    all_sources = sorted(list(source_counts.keys()))
    overlap_matrix = {s1: {s2: 0 for s2 in all_sources} for s1 in all_sources}

    for r in records:
        primary = r.source_name
        overlap_matrix[primary][primary] += 1
        for dup in r.duplicates_found_in:
            sec = dup.source_name
            if sec in overlap_matrix[primary]:
                overlap_matrix[primary][sec] += 1

    # Size distributions
    node_counts = [r.node_count for r in records]
    edge_counts = [r.edge_count for r in records]

    df_nodes = pd.Series(node_counts)
    df_edges = pd.Series(edge_counts)

    node_stats = {
        "min": int(df_nodes.min()),
        "mean": round(float(df_nodes.mean()), 2),
        "median": float(df_nodes.median()),
        "p75": float(df_nodes.quantile(0.75)),
        "max": int(df_nodes.max()),
    }
    edge_stats = {
        "min": int(df_edges.min()),
        "mean": round(float(df_edges.mean()), 2),
        "median": float(df_edges.median()),
        "p75": float(df_edges.quantile(0.75)),
        "max": int(df_edges.max()),
    }

    # Features
    ai_share = round(sum(1 for r in records if r.has_ai_nodes) / total_clean, 4)
    code_share = round(sum(1 for r in records if r.has_code_node) / total_clean, 4)
    webhook_share = round(sum(1 for r in records if r.has_webhook_trigger) / total_clean, 4)

    # Near duplicate clusters
    fp_clusters = Counter(r.structural_fingerprint for r in records)
    near_dup_clusters = {fp: c for fp, c in fp_clusters.items() if c > 1}

    return {
        "total_clean_workflows": total_clean,
        "provenance_breakdown": dict(prov_counts),
        "source_breakdown": dict(source_counts),
        "rejection_breakdown": dict(reject_counts),
        "overlap_matrix": overlap_matrix,
        "node_stats": node_stats,
        "edge_stats": edge_stats,
        "ai_share": ai_share,
        "code_share": code_share,
        "webhook_share": webhook_share,
        "near_duplicate_cluster_count": len(near_dup_clusters),
        "near_duplicate_workflows_involved": sum(near_dup_clusters.values()),
    }


def generate_stats_report(
    manifest_path: Path = Path("data/manifest.jsonl"),
    rejects_path: Path = Path("data/rejects.jsonl"),
    output_dir: Path = Path("data"),
) -> Tuple[str, str]:
    """Generate both Markdown and CSV statistical summaries."""
    stats = compute_dataset_statistics(manifest_path, rejects_path)
    output_dir.mkdir(parents=True, exist_ok=True)

    md_lines: List[str] = [
        "# FlowLint Dataset Statistics Report",
        "",
        f"- **Total Deduplicated Clean Workflows**: {stats.get('total_clean_workflows', 0)}",
        f"- **AI LangChain Nodes Prevalence**: {stats.get('ai_share', 0) * 100:.1f}%",
        f"- **Code/Function Nodes Prevalence**: {stats.get('code_share', 0) * 100:.1f}%",
        f"- **Webhook Trigger Prevalence**: {stats.get('webhook_share', 0) * 100:.1f}%",
        "",
        "## Provenance Breakdown",
        "| Provenance Class | Workflow Count | Share |",
        "| :--- | :--- | :--- |",
    ]

    total = stats.get("total_clean_workflows", 1) or 1
    for p_class, cnt in stats.get("provenance_breakdown", {}).items():
        share = (cnt / total) * 100
        md_lines.append(f"| `{p_class}` | {cnt} | {share:.1f}% |")

    md_lines.extend([
        "",
        "## Sources Breakdown",
        "| Source Repository | Unique Workflows |",
        "| :--- | :--- |",
    ])
    for s_name, cnt in stats.get("source_breakdown", {}).items():
        md_lines.append(f"| `{s_name}` | {cnt} |")

    md_lines.extend([
        "",
        "## Rejection Reasons (data/rejects.jsonl)",
        "| Reason Code | Count |",
        "| :--- | :--- |",
    ])
    for r_reason, cnt in stats.get("rejection_breakdown", {}).items():
        md_lines.append(f"| `{r_reason}` | {cnt} |")

    md_lines.extend([
        "",
        "## Workflow Complexity Distribution",
        "| Metric | Min | Mean | Median | P75 | Max |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ])
    n_st = stats.get("node_stats", {})
    e_st = stats.get("edge_stats", {})
    md_lines.append(f"| **Node Count** | {n_st.get('min')} | {n_st.get('mean')} | {n_st.get('median')} | {n_st.get('p75')} | {n_st.get('max')} |")
    md_lines.append(f"| **Edge Count** | {e_st.get('min')} | {e_st.get('mean')} | {e_st.get('median')} | {e_st.get('p75')} | {e_st.get('max')} |")

    md_lines.extend([
        "",
        "## Near-Duplicate Structural Clusters",
        f"- **Total Near-Duplicate Clusters**: {stats.get('near_duplicate_cluster_count', 0)}",
        f"- **Workflows Sharing Structural Fingerprint**: {stats.get('near_duplicate_workflows_involved', 0)}",
        "> *Note: Near duplicates share the exact multiset of node types and edge counts but differ in node parameters.*",
    ])

    report_md = "\n".join(md_lines)
    (output_dir / "dataset_stats.md").write_text(report_md, encoding="utf-8")

    # Generate CSV of provenance breakdown
    prov_rows = [{"provenance_class": k, "count": v} for k, v in stats.get("provenance_breakdown", {}).items()]
    df_prov = pd.DataFrame(prov_rows)
    df_prov.to_csv(output_dir / "provenance_stats.csv", index=False)

    return report_md, str(output_dir / "dataset_stats.md")


def generate_threats_to_validity(output_path: Path = Path("docs/threats_to_validity.md")) -> None:
    """Auto-generate draft docs/threats_to_validity.md discussing academic threats."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    content = """# Empirical Threats to Validity (FlowLint Thesis)

This document formalizes the internal, external, and construct validity threats identified during the dataset curation and static analysis of n8n workflows.

---

### 1. Template Sanitization Bias (Construct Validity)
- **Threat**: Public template repositories (such as `Danitilahun/n8n-workflow-templates`, `Zie619/n8n-workflows`) are intentionally sanitized before publishing. Authors explicitly strip actual API keys, passwords, and sensitive production credentials, or replace them with placeholder expressions (`={{ $env.API_KEY }}`).
- **Consequence**: The empirical occurrence of hardcoded credentials (Rule D02) in public templates is artificially low compared to private, production enterprise n8n instances.
- **Mitigation in FlowLint**: FlowLint explicitly addresses this via a **Synthetic Defect Mutation Engine** (`data/synthetic/`), which systematically injects hardcoded credentials, stripping errors, and cycle bugs into clean templates to measure detector recall without contaminating the real-world sample.

---

### 2. Provenance Imbalance (External Validity)
- **Threat**: Certain mass repositories (e.g., `ritik-prog/n8n-automation-templates-5000`) dominate raw file counts, while individual personal configurations or forum reports are much smaller in volume.
- **Consequence**: If datasets are evaluated naively in aggregate, the high volume of low-quality or LLM-generated templates would skew precision and recall figures.
- **Mitigation in FlowLint**: All evaluation metrics are **stratified by declared Provenance Class** (`template_curated`, `generated_or_unverified`, `forum_reported`). The classes are declared in `configs/sources.yaml` and never silently pooled.

---

### 3. Generated-Workflow Contamination (Internal Validity)
- **Threat**: Mass repositories often contain templates synthesized by early-generation LLMs that hallucinate non-existent node types or invalid `typeVersion` specifications.
- **Consequence**: Defect distributions in generated workflows fundamentally differ from human-authored workflows (higher rates of D10 Unknown Types, D12 Broken References).
- **Mitigation in FlowLint**: The `labeling_pool` strictly caps `generated_or_unverified` workflows at a configurable ratio (default 25%), ensuring that human-curated patterns form the core benchmark.

---

### 4. Duplicate Inflation (Statistical Validity)
- **Threat**: Popular templates are widely forked, cloned, and republished across multiple repositories with only trivial changes to node canvas coordinates (`position`), UUIDs (`id`), or webhook IDs (`webhookId`).
- **Consequence**: Evaluating on un-deduplicated sets leads to data leakage between dev and test splits, and artificially inflates evaluation metrics.
- **Mitigation in FlowLint**: Strict **Canonical SHA-256 Hashing** strips visual layout, node IDs, and top-level metadata before assigning a workflow to the dataset. Cross-repo duplicates are indexed into `duplicates_found_in` within `data/manifest.jsonl` rather than kept as separate test subjects.
"""
    output_path.write_text(content, encoding="utf-8")
