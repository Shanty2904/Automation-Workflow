# FlowLint: Static Analyzer & Automated Repair Studio for n8n Workflows

FlowLint is a static analyzer, inter-procedural taint tracking engine, and automated repair studio for n8n visual automation workflow definitions. Built as a zero-cloud, 100% locally reproducible system for visual workflow reliability and security.

---

## 🌟 Quick Start: Interactive Web UI

Launch the complete aesthetic dark-theme web dashboard with a single command:

```bash
# Launch interactive dashboard (auto-opens http://127.0.0.1:8000 in browser)
python -m flowlint.cli ui

# Or specify custom port/host without auto-opening
python -m flowlint.cli ui --host 127.0.0.1 --port 8080 --no-open
```

### Dashboard Features:
1. **Workflow Checker**:
   - Live JSON editor with syntax validation.
   - Drag-and-drop workflow file upload or instant sample picker (real samples & synthetic defect mutants).
   - Dynamic SVG visual workflow topology graph: node color-coded by category (Trigger, Action, Logic, Transformation) with pulsating defect indicators.
   - Multi-severity defect findings panel (Critical, High, Medium, Low, Info) with rule IDs, affected paths, and SARIF export.
2. **Taint Data-Flow**:
   - Visualizes untrusted external sources (Webhooks, HTTP queries, Forms) propagating through expressions (`$json`, `$node`) to dangerous sinks (Shell execution, SQL queries, HTTP headers).
   - Sanitizer detection (neutralization via schema validation or validation nodes).
3. **Repair Studio**:
   - Side-by-side before & after workflow inspector.
   - RFC 6902 JSON patch generator (`add`, `replace`, `remove`, `test`).
   - Strict allowlist verification (no arbitrary deletes or structural corruptions).
   - One-click "Download Patched Workflow" button.
4. **Corpus Explorer**:
   - Interactive breakdown of the 9,120 clean workflow corpus across 6 provenance classes.
   - Stratified train/dev/test splits (dev: 6,387, frozen test set: 2,733, labeling pool: 300).
5. **Academic Evaluation & Benchmark**:
   - Head-to-head comparison against baselines (`valn8n` structural linter and `naive_regex`).
   - Precision, recall, and F1 scores with 95% bootstrap confidence intervals.

---

## 🛠️ CLI Reference

### 1. Static Workflow Analysis
```bash
# Scan a single workflow or directory
python -m flowlint.cli scan path/to/workflow.json

# Scan with SARIF report output
python -m flowlint.cli scan path/to/workflow.json --sarif report.sarif

# Scan without dataflow analysis
python -m flowlint.cli scan path/to/workflow.json --no-dataflow
```

### 2. Automated Repair
```bash
# Repair a workflow deterministically
python -m flowlint.cli repair path/to/workflow.json --output repaired.json

# Repair targeting a specific rule (e.g., D08 command injection or D02 error handling)
python -m flowlint.cli repair path/to/workflow.json --rule D08 --output repaired.json
```

### 3. Dataset & Benchmark Harness
```bash
# Clean, deduplicate, and validate raw workflows
python -m flowlint.cli data clean

# Generate synthetic defect mutants
python -m flowlint.cli data mutate --count 50

# Run evaluation benchmark across all baseline tools
python -m flowlint.cli eval benchmark
```

---

## 🛡️ Supported Defect Rules (D01 – D12)

| Rule ID | Name | Severity | Detection Mechanism |
| :--- | :--- | :--- | :--- |
| **D01** | Cyclical Execution Loop | CRITICAL | Tarjan's strongly connected components algorithm on non-split loop graphs |
| **D02** | Missing Error Handler | MEDIUM | Identifies failure-prone nodes (HTTP, Database, Shell) without error branches |
| **D03** | Dead / Unreachable Node | LOW | Reachability traversal from trigger and source nodes |
| **D04** | Hardcoded Secret | HIGH | Shannon entropy and regex matching for high-entropy API keys/tokens |
| **D05** | Deprecated Node Type Version | MEDIUM | Version check against current n8n node specifications |
| **D06** | Invalid Parameter Reference | HIGH | Expression syntax parser checking `$node["..."]` existence |
| **D07** | Disabled Node in Active Path | INFO | Path traversal identifying disabled nodes blocking execution |
| **D08** | Command & Code Injection | CRITICAL | Inter-procedural taint tracking from untrusted triggers to shell sinks |
| **D09** | Server-Side Request Forgery | HIGH | Taint tracking from untrusted input to HTTP Request URL destinations |
| **D10** | Missing Authentication | HIGH | Identifies unauthenticated webhook endpoints |
| **D11** | Unbounded Batch Processing | MEDIUM | Detects un-split arrays feeding high-volume external sinks |
| **D12** | Sensitive Data in Query/Log | HIGH | Taint tracking of sensitive keys into cleartext query parameters or logs |

---

## 🧪 Testing

FlowLint maintains a comprehensive test suite (88 unit and integration tests):
```bash
python -m pytest
```
