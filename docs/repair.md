# FlowLint Automated Repair Loop & Baseline Fixer Specification (`docs/repair.md`)

## 1. Academic Motivation & Theoretical Framework

Automated Program Repair (APR) for traditional textual codebases (e.g. Java, C, Python) typically operates on Abstract Syntax Trees (ASTs) or unified diff hunks. However, in low-code visual workflow engines like n8n:
1. The execution semantics are encoded in complex JSON documents containing node configuration trees and multigraph connection dictionaries.
2. Full-file LLM text re-generation is prone to hallucination, schema corruption, non-deterministic key reordering, loss of visual canvas layout (`position`), and silent deletion of unrelated nodes.

FlowLint overcomes this fundamental limitation by modeling repair as a **transactional sequence of RFC 6902 JSON Patch operations**:

$$\Delta = [ \delta_1, \delta_2, \dots, \delta_m ], \quad \text{where } \delta_i = \langle \text{op}, \text{path}, \text{value} \rangle$$

applied directly to the workflow JSON document:

$$\mathcal{W}' = \text{apply}(\mathcal{W}, \Delta)$$

This guarantees:
- **Surgical Precision**: Only the affected parameter or attribute is modified; unrelated nodes and connections remain byte-for-byte identical.
- **Token Efficiency**: LLM prompts and completions require dozens of tokens rather than thousands.
- **Formal Verification**: Proposed patches are checked against deterministic safety invariants before execution.

---

## 2. Safety Invariants & Allowlist Validation

To prevent adversarial repair behavior or degenerate "trivial fixes" (such as deleting an ingress trigger to eliminate a webhook finding), every proposed patch is audited by `flowlint.repair.allowlist` before application:

| Invariant Code | Disallowed Operation | Academic Rationale |
| :--- | :--- | :--- |
| **INV-01: Operation Set** | `op` $\notin \{\text{add}, \text{replace}, \text{remove}, \text{test}\}$ | Limits modifications to well-defined transactional primitives. |
| **INV-02: Pointer Integrity** | `path` not starting with `/` | Enforces valid RFC 6901 pointer syntax. |
| **INV-03: No Trigger Deletion** | `op == "remove"` targeting `TRIGGER` nodes | Prevents trivial elimination of entry points (webhooks, forms, chats). |
| **INV-04: No Type Mutation** | Modifying `/nodes/{idx}/type` | Prevents bypassing rules by changing a node's identity (e.g. converting `httpRequest` into `noOp`). |
| **INV-05: No Root Annihilation** | Removing `/nodes` or `/connections` | Prevents clearing the workflow into an empty document. |

---

## 3. The Multi-Stage Verification Loop

```
+-----------------------------------------------------------------------------------+
|                            FlowLint Repair Architecture                           |
+-----------------------------------------------------------------------------------+
|                                                                                   |
|  [ Defect Finding ]                                                               |
|          |                                                                        |
|          v                                                                        |
|  +--------------------+                                                           |
|  | Fixer Engine       | ----> Propose RFC 6902 JSON Patch Array                   |
|  | (Ollama / Determ)  |                                                           |
|  +--------------------+                                                           |
|          |                                                                        |
|          v                                                                        |
|  +--------------------+       Violated                                            |
|  | Safety Allowlist   | -----------------> [ Reject & Feedback Violation ]        |
|  +--------------------+                                   |                       |
|          | Compliant                                      |                       |
|          v                                                |                       |
|  +--------------------+       Syntax Error                |                       |
|  | RFC 6902 Engine    | -----------------> [ Reject & Feedback Syntax Error ]     |
|  +--------------------+                                   |                       |
|          | Applied                                        |                       |
|          v                                                |                       |
|  +--------------------+       Invalid                     |                       |
|  | Schema & Pydantic  | -----------------> [ Reject & Feedback Schema Error ]     |
|  +--------------------+                                   |                       |
|          | Valid                                          |                       |
|          v                                                |                       |
|  +--------------------+       Unresolved / Regression     |                       |
|  | Re-Run FlowLint    | -----------------> [ Reject & Feedback Diagnostics ]      |
|  +--------------------+                                   |                       |
|          |                                                |                       |
|          | Zero Regressions & Target Resolved             |                       |
|          v                                                v                       |
|     [ ACCEPTED ]                            [ Next Attempt (up to 3) ]            |
|                                                                                   |
+-----------------------------------------------------------------------------------+
```

---

## 4. Fixer Implementations

### 4.1 Local Ollama Agent (`qwen2.5:14b`)
- Integrates with local Ollama daemon on `localhost:11434`.
- Employs zero-shot prompt engineering instructing the model on n8n schema conventions and RFC 6902 output syntax.
- **Zero API Cost & Privacy**: All inference executes entirely on local consumer hardware without sending private workflows to third-party cloud providers.
- **Offline Simulation Fallback**: If the Ollama daemon is offline or uninstalled, automatically falls back to deterministic simulation, preserving test suite reproducibility.

### 4.2 Deterministic Rule-Based Fixer Baseline
Acts as the empirical baseline and fallback generator, synthesizing exact patches:
- **D01 (No Error Handling)**: Injects `retryOnFail: true`, `maxTries: 3`, `waitBetweenTries: 5000`.
- **D02 (Hardcoded Secrets)**: Replaces literal secret tokens with `YOUR_CREDENTIAL_PLACEHOLDER`.
- **D03 (Mutating HTTP)**: Configures retry policies and adds idempotency safeguarding.
- **D04 (Unguarded Webhook)**: Configures `parameters.authentication = "headerAuth"`.
- **D05 (Orphan Nodes)**: Sets `disabled: true` on unused disconnected nodes.
- **D10 (Missing typeVersion)**: Sets `typeVersion: 1`.
- **D11 (Disabled Node on Path)**: Re-enables node with `disabled: false`.
- **D12 (Broken Expression Reference)**: Substitutes fallback reference expressions.

---

## 5. Audit Logging (`data/repair_audit.jsonl`)

Every repair session appends a permanent, machine-readable audit record to `data/repair_audit.jsonl`:

```json
{
  "timestamp": "2026-10-23T09:20:32.838203+00:00",
  "workflow_name": "Template 1229",
  "target_rule_id": "D01",
  "target_node_name": "Airtable",
  "fixer_type": "deterministic",
  "is_success": true,
  "attempts_count": 1,
  "applied_patch": [
    {"op": "add", "path": "/nodes/2/retryOnFail", "value": true},
    {"op": "add", "path": "/nodes/2/maxTries", "value": 3},
    {"op": "add", "path": "/nodes/2/waitBetweenTries", "value": 5000}
  ],
  "initial_findings_count": 2,
  "final_findings_count": 1,
  "duration_seconds": 0.001
}
```

---

## 6. CLI Usage

```bash
# Repair all defects in a workflow using the deterministic baseline fixer
flowlint repair data/synthetic/mutant_D01_c2ae1744bc5f.json --output repaired.json

# Repair specific defect class (e.g. D01) using local Ollama model
flowlint repair workflow.json --rule D01 --fixer ollama --output repaired.json

# Run repair with audit logging disabled
flowlint repair workflow.json --no-audit
```
