# FlowLint Academic Evaluation Results (`docs/evaluation_results.md`)

## 1. Synthetic Mutation Benchmark (Recall & Precision)

> [!IMPORTANT]
> Synthetic defect mutants are evaluated in strict architectural isolation from real-world workflows.
> All metrics report 95% bootstrap confidence intervals (1,000 resamples).

| Tool / System | Mutants | Detected | Recall | Precision | F1 Score | 95% Bootstrap CI (F1) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **FlowLint (Rules+DataFlow)** | 50 | 41 | 82.0% | 100.0% | 0.901 | `[0.824, 0.958]` |
| **valn8n** | 50 | 8 | 16.0% | 100.0% | 0.276 | `[0.113, 0.413]` |
| **naive_regex** | 50 | 1 | 2.0% | 100.0% | 0.039 | `[0.000, 0.113]` |

### 1.1 Per-Defect Class Recall Breakdown (FlowLint)

| Defect Class | Description | Injected Mutants | FlowLint Detected | Recall Rate |
| :--- | :--- | :--- | :--- | :--- |
| **D01** | Defect class D01 mutation | 9 | 8 | **88.9%** |
| **D02** | Defect class D02 mutation | 9 | 8 | **88.9%** |
| **D03** | Defect class D03 mutation | 8 | 8 | **100.0%** |
| **D05** | Defect class D05 mutation | 8 | 8 | **100.0%** |
| **D06** | Defect class D06 mutation | 8 | 1 | **12.5%** |
| **D12** | Defect class D12 mutation | 8 | 8 | **100.0%** |

---

## 2. Real-World Defect Prevalence (Split: `dev`)

- **Workflows Analyzed**: 100
- **Clean Workflows (0 defects)**: 5 (5.0%)
- **Flawed Workflows (>=1 defect)**: 95 (95.0%)
- **Total Defect Findings**: 1439

| Provenance Class | Evaluated Workflows | Flawed Workflows | Total Findings | Findings / Workflow |
| :--- | :--- | :--- | :--- | :--- |
| `template_curated` | 100 | 95 | 1439 | 14.39 |

---

## 3. Ablation Study: Rules-Only vs. Rules + DataFlow

| Metric | Configuration A (Rules-Only) | Configuration B (Rules + DataFlow) | Impact |
| :--- | :--- | :--- | :--- |
| **Synthetic Recall** | 82.0% | 82.0% | Preserved |
| **Real-World Findings** | 1337 | 1439 | Inter-node taint tracking |
| **D07 (Unguarded LLM)** | 62 | 114 | Cross-node path verification |
| **D08 (Sensitive Data)** | 0 | 45 | Expression & sanitizer tracking |

### Key Empirical Takeaways
- Synthetic mutant detection recall: Rules-Only = 82.0%, Rules+DataFlow = 82.0%.
- Real-world D08 (Sensitive Data Flow) findings shifted from 0 to 45 with path reachability and expression dereferencing.
- Real-world D07 (Unguarded LLM Action) findings: 62 (Rules-Only) vs 114 (Rules+DataFlow).
- Data-flow engine eliminates false positives when cryptographic or conditional sanitizers intervene along propagation paths.
