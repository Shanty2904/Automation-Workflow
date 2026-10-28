# FlowLint Phase 3 Handoff & Operator Manual

This document provides a reference for every command, option flag, safety guard, and persistent artifact established through Phase 3.

---

## 1. CLI Commands Reference

### Dataset Management (`flowlint data`)

#### `flowlint data collect`
Shallow-clones (`--depth 1`) declared repositories from `configs/sources.yaml`, auditing commit SHAs and license files.
- **Flags**:
  - `--config, -c [PATH]`: Path to declared sources YAML (default: `configs/sources.yaml`).
  - `--raw-dir [PATH]`: Storage directory for raw repository clones (default: `data/raw`).
  - `--refresh`: Force deletion and re-cloning of existing local repositories.
- **Outputs**:
  - `data/raw/<source_name>/`: Shallow git clones (gitignored).

#### `flowlint data clean`
Traverses `data/raw/`, validates workflow structure, deduplicates via canonical SHA-256, logs rejects, and generates the manifest audit trail.
- **Flags**:
  - `--raw-dir [PATH]`: Input directory of raw clones (default: `data/raw`).
  - `--clean-dir [PATH]`: Output directory for deduplicated workflows (default: `data/clean`).
  - `--manifest [PATH]`: Output JSONL manifest (default: `data/manifest.jsonl`).
  - `--rejects [PATH]`: Non-workflow reject log (default: `data/rejects.jsonl`).
  - `--config, -c [PATH]`: Sources declaration file (default: `configs/sources.yaml`).
- **Outputs**:
  - `data/clean/<canonical_hash>.json`: Unique, canonicalized n8n workflow files.
  - `data/rejects.jsonl`: Rejection audit log with structured reason codes.
  - `data/manifest.jsonl`: Master provenance manifest with duplicate tracking.

#### `flowlint data stats`
Computes statistical distributions, cross-repo overlap matrix, and generates thesis reports.
- **Flags**:
  - `--manifest [PATH]`: Manifest path (default: `data/manifest.jsonl`).
  - `--rejects [PATH]`: Rejects path (default: `data/rejects.jsonl`).
  - `--out-dir [PATH]`: Output directory (default: `data`).
- **Outputs**:
  - `data/dataset_stats.md`: Markdown report of counts, complexity, and clusters.
  - `data/provenance_stats.csv`: CSV breakdown of provenance classes.
  - `docs/threats_to_validity.md`: Academic threats-to-validity analysis.

#### `flowlint data split`
Generates reproducible, stratified dev/test splits and draws a 300-workflow labeling pool.
- **Flags**:
  - `--manifest [PATH]`: Master manifest path (default: `data/manifest.jsonl`).
  - `--splits-dir [PATH]`: Output splits directory (default: `data/splits`).
  - `--seed [INT]`: Fixed random seed (default: `42`).
  - `--i-know-this-is-the-test-set`: Override safety guard to overwrite frozen test split.
- **Outputs**:
  - `data/splits/dev.json`: Array of canonical hashes assigned to dev split.
  - `data/splits/test.json`: Array of canonical hashes assigned to FROZEN test split.
  - `data/splits/labeling_pool.json`: 300 stratified candidate workflows (200 dev, 100 test).

#### `flowlint data import-issue`
Manually imports a real-world bug report from community forums/issue trackers under `forum_reported` provenance.
- **Flags**:
  - `--file, -f [PATH]`: Path to workflow JSON file (**required**).
  - `--url, -u [TEXT]`: Source community URL (**required**).
  - `--desc, -d [TEXT]`: Defect problem summary (**required**).
  - `--class, -c [TEXT]`: Taxonomy defect class (e.g., `D01`-`D12`) (**required**).
  - `--node, -n [TEXT]`: Target node name (optional).
- **Outputs**:
  - `data/issues/<hash>.json`: Workflow JSON.
  - `data/issues/<hash>.meta.json`: Audit metadata sidecar.
  - `data/clean/<hash>.json`: Indexed clean workflow.
  - Appended record in `data/manifest.jsonl`.

#### `flowlint data mutate`
Generates ground-truth synthetic defect mutants from clean seeds to test detector recall.
- **Flags**:
  - `--num, -n [INT]`: Number of synthetic mutants to generate (default: `30`).
  - `--seed [INT]`: Deterministic RNG seed (default: `42`).
  - `--clean-dir [PATH]`: Input clean directory (default: `data/clean`).
  - `--out-dir [PATH]`: Output synthetic directory (default: `data/synthetic`).
- **Outputs**:
  - `data/synthetic/<mutant_id>.json`: Mutated workflow files.
  - `data/synthetic/mutations.jsonl`: Ground-truth injection log with RFC 6901 pointers.

---

### Ground-Truth Labeling & Agreement (`flowlint label`)

#### `flowlint label`
Launches the interactive Rich terminal labeling UI.
- **Flags**:
  - `--annotator, -a [TEXT]`: Annotator identifier (default: `annotator1`).
  - `--split, -s [dev|test]`: Target split to label (default: `dev`).
  - `--pool [PATH]`: Path to labeling pool (default: `data/splits/labeling_pool.json`).
  - `--reannotate-sample [PERCENT]`: Sample ratio for intra-rater agreement (e.g. `15%`).
  - `--i-know-this-is-the-test-set`: Override flag required if `--split test` is selected.
- **Interactive Hotkeys**:
  - `[a]`: Add defect annotation (prompts for defect class, node, note).
  - `[c]`: Log new defect candidate for open coding (prompts for node and qualitative note).
  - `[d]`: Mark workflow as defect-free and proceed to next.
  - `[f]`: Toggle automated analyzer findings (hidden by default to prevent anchoring bias).
  - `[s]`: Save current annotations and proceed to next workflow.
  - `[q]`: Save progress and safely exit session.
- **Outputs**:
  - `data/labeled/<annotator_id>/<workflow_hash>.json`: Individual annotation records tracking timestamps, duration, and defect lists.

#### `flowlint label candidates`
Analyzes and aggregates all qualitative open-coding observations logged via `[c]`.
- **Flags**:
  - `--file, -f [PATH]`: Path to candidates log (default: `data/labeled/taxonomy_candidates.jsonl`).
- **Outputs**:
  - Console table grouping candidate notes by similarity, frequency count, target nodes, and annotator IDs.

#### `flowlint label agreement`
Computes inter-rater reliability metrics between two annotators.
- **Flags**:
  - `--a1 [TEXT]`: First annotator ID (default: `annotator1`).
  - `--a2 [TEXT]`: Second annotator ID (default: `annotator2`).
  - `--labeled-dir [PATH]`: Annotations root directory (default: `data/labeled`).
- **Outputs**:
  - Console report with Exact Match Ratio, Macro Cohen's Kappa, and Per-Class Kappa.
  - `data/labeled/adjudicated/disagreements.jsonl`: Conflict log containing all differing workflow evaluations for thesis adjudication.

---

## 2. Directory Artifacts Layout

```
c:\project\
├── configs/
│   ├── sources.yaml                # Declared repository origins and provenance classes
│   └── taxonomy.yaml               # Versioned defect taxonomy (D01-D12, OTHER)
├── data/
│   ├── clean/                      # 9,120 deduplicated canonical workflows (<hash>.json)
│   ├── raw/                        # Shallow cloned git repositories (gitignored)
│   ├── splits/
│   │   ├── dev.json                # 6,387 dev workflow hashes
│   │   ├── test.json               # 2,733 FROZEN test workflow hashes
│   │   └── labeling_pool.json      # 300 stratified candidates (200 dev, 100 test)
│   ├── labeled/
│   │   ├── <annotator_id>/         # Saved annotations (<hash>.json)
│   │   ├── adjudicated/            # Disagreement exports and adjudicated ground truth
│   │   └── taxonomy_candidates.jsonl # Emerging qualitative observations from open coding
│   ├── issues/                     # Manually imported forum reports (<hash>.json, .meta.json)
│   ├── synthetic/
│   │   ├── mutant_*.json           # Mutated defect workflows
│   │   └── mutations.jsonl         # Injection audit log with RFC 6901 pointers
│   ├── dataset_stats.md            # Statistical summary report
│   ├── provenance_stats.csv        # Provenance distribution CSV
│   ├── rejects.jsonl               # Non-workflow reject audit log (517 records)
│   └── manifest.jsonl              # Master provenance audit trail (9,120 records)
├── docs/
│   ├── phase3_handoff.md           # This operator manual
│   ├── srs.md                      # Formal Software Requirements Specification (v0.3)
│   └── threats_to_validity.md      # Academic threats to validity analysis
```
