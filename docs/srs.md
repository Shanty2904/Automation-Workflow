# Software Requirements Specification (SRS)
## Project: FlowLint (Static Analysis & LLM-Assisted Repair for n8n Workflows)
**Document Version:** 1.0.0 (Milestone: Final Thesis Release Complete)  
**Author:** Shantanu Hambre 
**Date:** October 2026  
**Status:** All Phases (0 – 7) Implemented & Verified  

---

### 1. Introduction & Academic Motivation

#### 1.1 Purpose
FlowLint is a research-grade static analysis and automated repair platform engineered specifically for n8n workflow definitions. Unlike traditional software codebases where static analyzers parse ASTs of source text (e.g., Python or TypeScript), visual dataflow languages represent execution semantics as directed multigraphs of configured nodes embedded within JSON documents. FlowLint provides:
1. A rigorous, defensive parsing engine converting n8n JSON into typed models and `networkx.MultiDiGraph` execution structures.
2. An auditable, reproducible dataset pipeline curating 9,000+ real-world workflows stratified by declared provenance classes.
3. An empirical ground-truth labeling and agreement harness for qualitative open-coding and inter-rater reliability.
4. A synthetic mutation engine for measuring detector recall on sanitized defect classes.
5. Static defect detection across 12 empirical defect classes (D01-D12) with zero-cost local execution and SARIF v2.1.0 reporting.
6. Inter-procedural data-flow and taint tracking across graph edges and implicit expression dereferences with sanitizer detection.
7. An academic evaluation harness computing Precision, Recall, and F1 with 95% bootstrap confidence intervals, comparative baseline adapters (valn8n, naive_regex, manual import), real-world empirical prevalence analysis, and ablation modeling.
8. An automated repair loop generating RFC 6902 JSON patch arrays with strict safety allowlist verification, local Ollama (`qwen2.5:14b`) integration, deterministic baseline fixing, and regression-free verification.

#### 1.2 Design Constraints & Environment
- **Local & Free Execution**: All static analysis, dataset collection, evaluation, and LLM repairs execute locally on consumer hardware with zero dependencies on commercial or paid APIs.
- **Platform Invariance**: Engineered for Windows development environments, requiring strict use of `pathlib.Path` and POSIX-independent subprocess invocation.
- **Traceability & Viva Defensibility**: Every architectural choice, schema transformation, rejection reason, mutation operator, and repair audit trail is reproducible and mathematically defensible.

---

### 2. Implemented Functional Requirements (Phases 0 – 7)

```
+----------------------------------------------------------------------------------------------------+
| ID       | Requirement Summary                       | Module / File               | Status       |
+----------+-------------------------------------------+-----------------------------+--------------+
| REQ-001  | Empirical Sample Inspection               | data/samples/               | Verified     |
| REQ-002  | Defensive JSON Workflow Parsing           | flowlint.parser.parser      | Verified     |
| REQ-003  | Typed Workflow & Node Models              | flowlint.parser.models      | Verified     |
| REQ-004  | Execution Multigraph Representation       | flowlint.parser.graph       | Verified     |
| REQ-005  | Expression Reference Extraction           | flowlint.parser.expressions | Verified     |
| REQ-006  | Core Finding & SARIF v2.1.0 Exporter      | flowlint.models             | Verified     |
| REQ-007  | Declared Sources & Provenance Schema      | configs/sources.yaml        | Verified     |
| REQ-008  | Shallow Git Repository Collector          | flowlint.data.collector     | Verified     |
| REQ-009  | Schema Cleaning & Structured Reject Log   | flowlint.data.cleaner       | Verified     |
| REQ-010  | Canonical Hashing & Structural Fingerprint| flowlint.data.dedup         | Verified     |
| REQ-011  | Audit Manifest & Cross-Repo Tracking      | flowlint.data.manifest      | Verified     |
| REQ-012  | Dataset Statistical & Threats Generator   | flowlint.data.stats         | Verified     |
| REQ-013  | Stratified Splits & Test Set Freeze Guard | flowlint.data.splitter      | Verified     |
| REQ-014  | Versioned Defect Taxonomy Configuration   | configs/taxonomy.yaml       | Verified     |
| REQ-015  | Terminal Labeling UI & Anchoring Guard    | flowlint.label.ui           | Verified     |
| REQ-016  | Review Duration & Timing Auditing         | flowlint.label.models       | Verified     |
| REQ-017  | Emerging Candidate Open Coding Review     | flowlint.label.ui           | Verified     |
| REQ-018  | Cohen's Kappa Inter-Rater Agreement       | flowlint.label.agreement    | Verified     |
| REQ-019  | Manual Real-World Issue Import            | flowlint.data.issues        | Verified     |
| REQ-020  | Ground-Truth Synthetic Mutation Engine    | flowlint.data.mutator       | Verified     |
| REQ-021  | Base Static Rule Abstraction              | flowlint.rules.base         | Verified     |
| REQ-022  | Rule D01: No Error Handling               | flowlint.rules.d01_no_error | Verified     |
| REQ-023  | Rule D02: Hardcoded Secrets Detection     | flowlint.rules.d02_secrets  | Verified     |
| REQ-024  | Rule D03: Mutating HTTP Without Retry     | flowlint.rules.d03_mutating | Verified     |
| REQ-025  | Rule D04: Unguarded Webhook Trigger       | flowlint.rules.d04_webhook  | Verified     |
| REQ-026  | Rule D05: Orphan Nodes & Missing Triggers | flowlint.rules.d05_orphan   | Verified     |
| REQ-027  | Rule D06: Uncontrolled Loops & Cycles     | flowlint.rules.d06_cycles   | Verified     |
| REQ-028  | Rule D07: Unguarded LLM-to-Action Path    | flowlint.rules.d07_llm_act  | Verified     |
| REQ-029  | Rule D08: Sensitive Data Flow to Sink     | flowlint.rules.d08_sens_data| Verified     |
| REQ-030  | Rule D09: Risky Code-Node Patterns        | flowlint.rules.d09_code     | Verified     |
| REQ-031  | Rule D10: Unknown Types & Invalid Version | flowlint.rules.d10_types    | Verified     |
| REQ-032  | Rule D11: Disabled Nodes on Active Path   | flowlint.rules.d11_disabled | Verified     |
| REQ-033  | Rule D12: Broken Expression References    | flowlint.rules.d12_expr_refs| Verified     |
| REQ-034  | Rule Engine Registry & Scan CLI Command   | flowlint.rules.engine, cli  | Verified     |
| REQ-035  | Taint Source Identification               | flowlint.dataflow.sources    | Verified     |
| REQ-036  | Dangerous Sink Classification             | flowlint.dataflow.sinks      | Verified     |
| REQ-037  | Sanitizer Neutralization Verification     | flowlint.dataflow.sanitizers | Verified     |
| REQ-038  | Graph & Expression Taint Propagation      | flowlint.dataflow.engine     | Verified     |
| REQ-039  | Traceable Taint Chain Models & SARIF Export| flowlint.dataflow.models    | Verified     |
| REQ-040  | Dataflow CLI Subcommand & Scan Flag       | flowlint.cli                 | Verified     |
| REQ-041  | Comparative Baseline Adapters             | flowlint.eval.baselines      | Verified     |
| REQ-042  | IR Metrics & Non-Parametric Bootstrap CIs | flowlint.eval.metrics        | Verified     |
| REQ-043  | Synthetic Mutation Benchmark Runner       | flowlint.eval.synthetic      | Verified     |
| REQ-044  | Real-World Defect Prevalence Analyzer     | flowlint.eval.real_world     | Verified     |
| REQ-045  | Ablation Study Framework                  | flowlint.eval.ablation       | Verified     |
| REQ-046  | Evaluation CLI & Guarded Test Set Harness | flowlint.eval.runner, cli    | Verified     |
| REQ-047  | RFC 6902 Patch Safety Allowlist           | flowlint.repair.allowlist    | Verified     |
| REQ-048  | Deterministic Rule-Based Fixer Baseline   | flowlint.repair.deterministic| Verified     |
| REQ-049  | Local Ollama Client (qwen2.5:14b)         | flowlint.repair.ollama_client| Verified     |
| REQ-050  | Multi-Stage Verification & Feedback Loop  | flowlint.repair.loop         | Verified     |
| REQ-051  | Persistent Repair Audit Trail Logging     | flowlint.repair.audit        | Verified     |
| REQ-052  | Automated Repair CLI Subcommand           | flowlint.cli                 | Verified     |
+----------------------------------------------------------------------------------------------------+
```

---

### 3. Detailed Architectural Specifications

#### 3.1 Core Data Models (`flowlint/models.py`)
- **`Severity`**: Enum [`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`], mapping to SARIF levels `error`, `warning`, `note`.
- **`Finding`**:
  ```python
  class Finding(BaseModel):
      rule_id: str
      severity: Severity
      node_name: str
      node_id: Optional[str]
      message: str
      evidence: Dict[str, Any]
      location_path: str  # RFC 6901 JSON pointer (starts with '/')
      suggested_fix_hint: str
  ```
- **SARIF Compatibility**: Implemented in `findings_to_sarif()` compliant with OASIS SARIF v2.1.0 specification.

#### 3.2 Workflow & Graph Engine (`flowlint/parser/`)
- **`Node`**: Accommodates integer and UUID string node IDs, modern `onError` vs legacy `continueOnFail`, transient retry properties (`retryOnFail`, `maxTries`, `waitBetweenTries`), and node type versions.
- **`WorkflowGraph`**: NetworkX `MultiDiGraph` with connection types (`"main"`, `"ai_*"`), source output indices (e.g. IF true=0, false=1), target input indices. Sticky notes (`n8n-nodes-base.stickyNote`) are segregated from execution graphs.
- **`expressions.py`**: Extracts regex-based cross-node references (`$node["..."]`, `$node.<name>`, `$('...')`) and environment variables (`$env.VAR`).

#### 3.3 Deduplication & Fingerprinting (`flowlint/data/dedup.py`)
- **Canonical Hash**: Deterministic SHA-256 after stripping:
  - Node attributes: `id`, `position`, `webhookId`.
  - Top-level metadata: `name`, `tags`, `versionId`, `meta`, `pinData`, `id`, `active`, `staticData`.
  - Keys sorted recursively, ensuring formatting and visual canvas movements produce zero hash drift.
- **Structural Fingerprint**: Multiset representation `edges:<count>|types:<type_1>:<count_1>,...` grouping topologically identical workflows differing only in parameter values.

#### 3.4 Provenance & Dataset Manifest (`flowlint/data/manifest.py`)
- Manifest records in `data/manifest.jsonl` preserve complete academic provenance:
  - `workflow_hash`, `clean_path`, `source_name`, `repo_url`, `commit_hash`, `provenance_class`, `original_filename`, `license_note`, `node_count`, `edge_count`, `distinct_node_types`, `has_ai_nodes`, `has_code_node`, `has_webhook_trigger`, `structural_fingerprint`, and `duplicates_found_in`.

#### 3.5 Frozen Split & Labeling Pool Guard (`flowlint/data/splitter.py`, `flowlint/label/ui.py`)
- Random seed fixed at 42.
- Stratification performed across `(provenance_class, node_count_bucket)` strata (`small_1_to_5`, `medium_6_to_15`, `large_16_plus`).
- **Freeze Invariant**: `data/splits/test.json` cannot be modified or re-split without passing `--i-know-this-is-the-test-set`.
- **Labeling Invariant**: The labeling tool defaults to `--split dev`. Requesting `--split test` is strictly rejected unless `--i-know-this-is-the-test-set` is passed.
- **Contamination Cap**: `generated_or_unverified` workflows are capped at 25% of the 300-workflow labeling pool.

#### 3.6 Evaluation Isolation Invariant (`flowlint/data/mutator.py`)
- Synthetic defect mutants reside exclusively in `data/synthetic/` with injection records in `data/synthetic/mutations.jsonl`.
- Synthetic mutant evaluations are architecturally decoupled and must never be merged into real-world precision/recall tables.

#### 3.7 Data-Flow & Taint Propagation Engine (`flowlint/dataflow/`)
- **Taint Models (`models.py`)**: Formal 4-element taint tuple tracking `TaintSource`, `TaintSink`, `path`, and `sanitizers`.
- **Source Identification (`sources.py`)**: Detects untrusted ingress triggers (webhooks, forms, chats), credentials ($env variables), PII patterns, and LLM generative outputs.
- **Sink Classification (`sinks.py`)**: Categorizes destinations into external network, messaging, privileged execution, and database mutation.
- **Sanitizer Verification (`sanitizers.py`)**: Inspects intermediate nodes for cryptographic hashing, conditional guards (IF/Switch), explicit field projections (Set keepOnlySet), and custom cleansing logic.
- **Propagation (`engine.py`)**: Traverses `networkx.MultiDiGraph` shortest paths and cross-node expression dereferences (`$('Node').item.json`), suppressing sanitized flows.
- **CLI & Integration (`cli.py`, `rules/engine.py`)**: Standalone `flowlint dataflow` command and `--dataflow` flag in `flowlint scan`.

#### 3.8 Academic Evaluation & Benchmark Architecture (`flowlint/eval/`)
- **Baseline Adapters (`baselines/`)**: Pluggable comparative adapters for `valn8n` (structural schema validator), `naive_regex` (keyword matching), and `manual_import` (CSV/JSON audit records).
- **Statistical Significance (`metrics.py`)**: Precision, Recall, and F1 computed with 95% non-parametric bootstrap confidence intervals (1,000 resamples, seed=42).
- **Synthetic Mutation Benchmark (`synthetic.py`)**: Evaluates tool recall on 50 controlled ground-truth mutants in strict isolation from real-world datasets.
- **Real-World Empirical Prevalence (`real_world.py`)**: Scans real-world split workflows (`data/splits/dev.json`) reporting clean vs flawed distributions stratified by declared provenance classes.
- **Ablation Modeling (`ablation.py`)**: Empirically quantifies the detection gain and false-positive reduction of inter-procedural dataflow against syntax-only rules.
- **Evaluation CLI & Guard (`cli.py`, `runner.py`)**: Central `flowlint eval run` command exporting publication-ready tables to `docs/evaluation_results.md` and `data/eval_summary.json`, enforcing the `--i-know-this-is-the-test-set` freeze guard on test splits.

#### 3.9 Automated Repair Loop & Baseline Fixer (`flowlint/repair/`)
- **RFC 6902 Patch Allowlist (`allowlist.py`)**: Strict safety invariants preventing ingress trigger deletion, node type alteration, and root structural corruption.
- **Deterministic Fixer Baseline (`deterministic.py`)**: Algorithmic patch generator fixing D01 (retry policies), D02 (safe credential placeholders), D03 (idempotency safeguards), D04 (webhook authentication), D05 (orphan disabling), D10 (typeVersions), D11 (active node re-enabling), and D12 (fallback expressions).
- **Local Ollama Integration (`ollama_client.py`)**: Drives local `qwen2.5:14b` with zero-API local inference and seamless offline fallback simulation.
- **Multi-Stage Verification Loop (`loop.py`)**: Applies patch transactionally, validates Pydantic schema, re-runs static and dataflow analysis, and verifies target defect resolution with zero regressions. Up to 3 retries with compiler/linter error feedback.
- **Audit Trail Logging (`audit.py`)**: Appends structured JSONL records to `data/repair_audit.jsonl` tracking attempts, patch operations, and latency.
- **Repair CLI (`cli.py`)**: Interactive `flowlint repair` command providing tabular repair summaries and exportable patched workflows.

---

### 4. Empirical Corpus Status (Milestone Verification)

| Metric | Measured Value |
| :--- | :--- |
| Raw JSON Files Scanned | 14,624 |
| Valid n8n Workflows | 14,107 |
| Rejected Non-Workflows (`data/rejects.jsonl`) | 517 |
| Unique Clean Canonical Workflows (`data/clean/`) | 9,120 |
| Duplicate Workflows Indexed (`data/manifest.jsonl`) | 4,987 |
| Dev Split Allocation | 6,387 workflows |
| Test Split Allocation (FROZEN) | 2,733 workflows |
| Labeling Pool Allocation | 300 workflows (200 dev, 100 test) |
| Near-Duplicate Structural Clusters | 840 clusters (4,248 workflows) |
| AI Nodes Prevalence | 11.2% |
| Code Nodes Prevalence | 21.3% |
| Webhook Trigger Prevalence | 38.8% |
| Synthetic Defect Mutants (`data/synthetic/`) | 50 mutants generated |
| Passing Unit Tests | 80 tests (100% passing across 9 suites) |
| Active Static Rules | 12 rules (D01–D12 fully implemented) |
| Data-Flow & Taint Analysis Engine | Fully integrated (`flowlint/dataflow/`) |
| Academic Evaluation Harness | Fully integrated (`flowlint/eval/`) |
| Automated Repair Loop | Fully integrated (`flowlint/repair/`) |

---

### 5. Roadmap & Final Thesis Traceability

- **Phase 0 & 1 (Completed)**: Schema research, defensive parser, typed Pydantic models, execution multigraphs, and SARIF v2.1.0 exporter.
- **Phase 2 (Completed)**: Git shallow clone pipeline, schema cleaner (14,624 raw -> 9,120 clean), canonical SHA-256 deduplication, manifest provenance, stratified split freeze guard.
- **Phase 3 (Completed)**: Rich terminal labeling tool with cognitive bias prevention, open coding candidate discovery, Cohen's Kappa agreement, real-world issue importer, synthetic mutation engine (50 mutants).
- **Phase 4 (Completed)**: Rule engine implementing empirical defect classes D01–D12 with positive/negative synthetic test suites, scan CLI command, and `docs/rules.md`.
- **Phase 5 (Completed)**: Inter-procedural data-flow & taint propagation engine with sanitizer verification (`docs/dataflow.md`).
- **Phase 6 (Completed)**: Academic evaluation harness, baseline adapters (`valn8n`, `naive_regex`, manual import), 95% bootstrap confidence intervals, and ablation modeling (`docs/evaluation_results.md`).
- **Phase 7 (Completed)**: Automated repair loop with RFC 6902 safety allowlist validation, local Ollama integration (`qwen2.5:14b`), deterministic baseline fixer, regression verification, and audit trail (`docs/repair.md`).
