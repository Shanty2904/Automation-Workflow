# Empirical Threats to Validity (FlowLint Thesis)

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
