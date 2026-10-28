# Changelog

All notable changes to the FlowLint project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

### Added - Phase 0 & Phase 1
- Initial repository setup and dependency specification (`pyproject.toml`, `.env.example`).
- Core data model `Finding` with RFC 6901 JSON pointer support and SARIF v2.1.0 serialization.
- Defensive n8n workflow parser supporting standard and LangChain AI nodes.
- Graph construction engine using `networkx.MultiDiGraph` with connection types, branch indexing, and sticky note segregation.
- Expression AST / regex analyzer for `$node` and `$('...')` cross-node dependency references.
- Test suite for models, defensive parser, and graph construction.

### Added - Phase 2 (Dataset Pipeline)
- Declared data source schema and loader (`configs/sources.yaml`, `flowlint/data/sources.py`) tracking 6 git repositories with strict provenance classifications.
- Idempotent git collector (`flowlint/data/collector.py`) capturing commit SHAs and license audits via shallow clone.
- Defensive validator and cleaner (`flowlint/data/cleaner.py`) logging non-workflow rejections to `data/rejects.jsonl`.
- Deterministic deduplication engine (`flowlint/data/dedup.py`) using layout-invariant canonical SHA-256 and multiset structural fingerprinting.
- Manifest audit logger (`flowlint/data/manifest.py`) generating `data/manifest.jsonl` with cross-repo duplicate tracking.
- Academic statistics and threats generator (`flowlint/data/stats.py`) producing `data/dataset_stats.md`, `data/provenance_stats.csv`, and `docs/threats_to_validity.md`.
- Stratified dataset splitter (`flowlint/data/splitter.py`) freezing `data/splits/test.json` and sampling a balanced 300-workflow labeling pool (`data/splits/labeling_pool.json`).
- CLI subcommands for `flowlint data` (`collect`, `clean`, `stats`, `split`).
- Comprehensive unit tests in `tests/test_dataset.py`.

### Added - Phase 3 (Labeling, Agreement, Issues & Synthetic Injection)
- Versioned taxonomy configuration (`configs/taxonomy.yaml`) specifying provisional defect classes D01-D12 and OTHER with severity rankings.
- Ground-truth annotation models and persistence (`flowlint/label/models.py`) writing to `data/labeled/<annotator_id>/<hash>.json` and candidate logging (`taxonomy_candidates.jsonl`).
- Interactive terminal labeling UI (`flowlint/label/ui.py`) with analyzer findings hidden by default to prevent anchoring bias, hotkey toggling (`[f]`), and double-annotation intra-rater sampling (`--reannotate-sample`).
- Agreement engine (`flowlint/label/agreement.py`) computing Cohen's Kappa overall and per defect class, with disagreement export for adjudication into `data/labeled/adjudicated/`.
- Manual real-world defect importer (`flowlint/data/issues.py`) adding community reports as `forum_reported` with manifest audit trails (`flowlint data import-issue`).
- Synthetic mutation engine (`flowlint/data/mutator.py`) injecting known defects (D01, D02, D03, D05, D06, D12) and maintaining a separated ground-truth evaluation corpus in `data/synthetic/` (`flowlint data mutate`).
- Unit tests in `tests/test_labeling.py` and `tests/test_mutator.py` bringing test suite to 24 passing tests.

### Added - Phase 4 (Rule Engine: D01–D12 Static Rules & Scan CLI)
- Base rule abstraction (`flowlint/rules/base.py`) providing a unified interface for all defect detectors.
- Static defect detection modules:
  - `D01` (`flowlint/rules/d01_no_error_handling.py`): Missing workflow errorWorkflow and unhandled risky actions.
  - `D02` (`flowlint/rules/d02_hardcoded_secrets.py`): High-entropy tokens ($H \ge 3.8$) and token signatures (Bearer, GitHub, Stripe, AWS, Slack, RSA).
  - `D03` (`flowlint/rules/d03_mutating_http.py`): Mutating HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`) without retryOnFail or idempotency headers.
  - `D04` (`flowlint/rules/d04_unguarded_webhook.py`): Unauthenticated webhook triggers lacking downstream deduplication guards.
  - `D05` (`flowlint/rules/d05_orphan_nodes.py`): In-degree 0 unreachable nodes and workflows lacking triggers.
  - `D06` (`flowlint/rules/d06_uncontrolled_cycles.py`): Simple cycles lacking bounded constructs (`SplitInBatches`) or external exit branches.
  - `D07` (`flowlint/rules/d07_unguarded_llm_action.py`): LangChain AI nodes connected to mutating external actions without validation (`IF`, `Switch`, `Filter`, `Wait`).
  - `D08` (`flowlint/rules/d08_sensitive_data_flow.py`): Sensitive fields (passwords, SSNs, credit cards, secret keys) dereferenced in external sinks.
  - `D09` (`flowlint/rules/d09_risky_code.py`): Risky APIs in Code nodes (`eval`, `child_process`, `fs`, `subprocess`, `os.system`).
  - `D10` (`flowlint/rules/d10_unknown_node_types.py`): Malformed/unregistered package types and invalid non-positive typeVersion numbers.
  - `D11` (`flowlint/rules/d11_disabled_nodes_on_path.py`): Nodes with `disabled: true` blocking active execution paths between predecessors and successors.
  - `D12` (`flowlint/rules/d12_broken_expression_references.py`): Parameter expressions dereferencing non-existent node names (`$node['...']` or `$('...')`).
- Central rule registry and orchestrator (`flowlint/rules/engine.py`).
- CLI scanning command `flowlint scan` supporting Rich table, JSON, and SARIF v2.1.0 output formats.
- Complete academic rules documentation in `docs/rules.md` detailing rationale, detection mechanics, fix suggestions, and false-positive/negative trade-offs.
- Comprehensive positive and negative unit tests in `tests/test_rules.py`, bringing repository test suite to 50 passing tests.

### Added - Phase 5 (Data-Flow & Taint Analysis Engine)
- Formal 4-element taint model (`flowlint/dataflow/models.py`) tracking sources, sinks, paths, and sanitizers.
- Source detection engine (`flowlint/dataflow/sources.py`) identifying untrusted ingress triggers, credentials, PII fields, and LLM generative outputs.
- Sensitive sink detection (`flowlint/dataflow/sinks.py`) categorizing external network APIs, messaging channels, privileged execution, and database mutations.
- Sanitizer verification (`flowlint/dataflow/sanitizers.py`) checking cryptographic hashing (Crypto), conditional guards (IF/Switch), explicit projections (Set keepOnlySet), and custom cleansing logic.
- Inter-procedural propagation engine (`flowlint/dataflow/engine.py`) tracing shortest graph paths and implicit cross-node expression dereferences (`$('...').item.json`).
- CLI command `flowlint dataflow` and integrated `--dataflow` flag in `flowlint scan`.
- Academic documentation in `docs/dataflow.md` and 12 unit tests in `tests/test_dataflow.py` (62 passing tests).

### Added - Phase 6 (Academic Evaluation Harness & Baseline Adapters)
- Information retrieval metrics engine (`flowlint/eval/metrics.py`) with 95% non-parametric bootstrap confidence intervals (1,000 iterations, seed=42).
- Comparative baseline adapters (`flowlint/eval/baselines/`):
  - `valn8n` structural validator.
  - `naive_regex` text keyword search.
  - `manual_import` for CSV and JSON external audit records.
- Synthetic mutation benchmark evaluator (`flowlint/eval/synthetic.py`) measuring isolated recall across controlled mutants.
- Real-world empirical prevalence analyzer (`flowlint/eval/real_world.py`) with frozen test-set guard protection.
- Ablation study framework (`flowlint/eval/ablation.py`) comparing Rules-Only vs Rules+DataFlow.
- Central runner (`flowlint/eval/runner.py`) exporting tables to `docs/evaluation_results.md` and `data/eval_summary.json`.
- CLI subcommands `flowlint eval run`, `flowlint eval synthetic`, `flowlint eval ablation`.
- 9 unit tests in `tests/test_eval.py` (71 passing tests).

### Added - Phase 7 (Automated Repair Loop & Baseline Fixer)
- RFC 6902 JSON patch safety allowlist validator (`flowlint/repair/allowlist.py`) enforcing invariants: no trigger deletion, no node type alteration, no root structural annihilation.
- Deterministic rule-based fixer baseline (`flowlint/repair/deterministic.py`) synthesizing surgical RFC 6902 patches for D01, D02, D03, D04, D05, D10, D11, and D12.
- Local Ollama LLM integration (`flowlint/repair/ollama_client.py`) targeting `qwen2.5:14b` with prompt engineering, markdown patch extraction, and offline fallback simulation.
- Multi-stage repair and verification loop (`flowlint/repair/loop.py`) applying patches transactionally, validating Pydantic schemas, re-running FlowLint static/dataflow analysis, and verifying target defect elimination with zero regressions (up to 3 retries with compiler/linter error feedback).
- Persistent audit logging (`flowlint/repair/audit.py`) writing to `data/repair_audit.jsonl`.
- CLI command `flowlint repair` supporting deterministic and ollama fixer backends with `--output` export and Rich summary tables.
- Comprehensive unit tests in `tests/test_repair.py`, achieving 80 passing tests across 9 suites (100% pass rate).
- Academic thesis documentation in `docs/repair.md` and final thesis release specification in `docs/srs.md` (v1.0.0).
