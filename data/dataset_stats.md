# FlowLint Dataset Statistics Report

- **Total Deduplicated Clean Workflows**: 9121
- **AI LangChain Nodes Prevalence**: 11.2%
- **Code/Function Nodes Prevalence**: 21.3%
- **Webhook Trigger Prevalence**: 38.8%

## Provenance Breakdown
| Provenance Class | Workflow Count | Share |
| :--- | :--- | :--- |
| `template_curated` | 4454 | 48.8% |
| `generated_or_unverified` | 4666 | 51.2% |
| `forum_reported` | 1 | 0.0% |

## Sources Breakdown
| Source Repository | Unique Workflows |
| :--- | :--- |
| `Danitilahun-templates` | 1969 |
| `enescingoz-awesome-templates` | 87 |
| `oxbshw-open-workflow-library` | 667 |
| `ritik-prog-templates-5000` | 4152 |
| `wassupjay-free-templates` | 202 |
| `Zie619-n8n-workflows` | 2043 |
| `forum_reported_issue` | 1 |

## Rejection Reasons (data/rejects.jsonl)
| Reason Code | Count |
| :--- | :--- |
| `missing_nodes` | 502 |
| `invalid_json` | 7 |
| `empty_file` | 1 |
| `zero_nodes` | 1 |
| `not_dict_object` | 6 |

## Workflow Complexity Distribution
| Metric | Min | Mean | Median | P75 | Max |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Node Count** | 1 | 9.51 | 5.0 | 11.0 | 246 |
| **Edge Count** | 0 | 7.51 | 3.0 | 8.0 | 305 |

## Near-Duplicate Structural Clusters
- **Total Near-Duplicate Clusters**: 840
- **Workflows Sharing Structural Fingerprint**: 4248
> *Note: Near duplicates share the exact multiset of node types and edge counts but differ in node parameters.*