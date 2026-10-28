# FlowLint Data-Flow & Taint Analysis Specification (`docs/dataflow.md`)

## 1. Academic Motivation & Theoretical Framework

Traditional static analysis for visual programming and low-code workflows (like n8n) often relies exclusively on per-node syntactic pattern matching (AST-like checks). However, real-world security vulnerabilities—such as **Command Injection via Untrusted Webhooks**, **Prompt Injection to Mutating Action**, and **PII Exfiltration to External APIs**—are inherently *relational* and *inter-procedural*. They depend on data traveling along control-flow edges or cross-node expression dereferences from an untrusted or sensitive **Source**, through intermediate processing, to a dangerous **Sink**.

FlowLint's Data-Flow Engine formalizes this with a directed provenance graph and a 4-element taint tuple:

$$\mathcal{T} = \langle \mathcal{S}_{src}, \mathcal{S}_{sink}, \Pi, \sigma \rangle$$

where:
- $\mathcal{S}_{src}$: The declared taint origin (e.g., untrusted webhook payload, environment secret, PII attribute, or LLM generation output).
- $\mathcal{S}_{sink}$: The sensitive operational destination (e.g., HTTP request, messaging client, database write, or privileged execution environment).
- $\Pi = [v_1, v_2, \dots, v_k]$: The ordered path of workflow nodes connecting source to sink in the execution multigraph (or via implicit expression dereferences).
- $\sigma \in \{\text{Sanitized}, \text{Unsanitized}\}$: The validation state determined by whether intermediate nodes $v_i \in \Pi$ effectively neutralize the specific taint category.

---

## 2. Taxonomy of Taint Elements

### 2.1 Taint Sources (`TaintType`)

| Category | Identifier | Description & Node Signatures |
| :--- | :--- | :--- |
| **Untrusted Input** | `UNTRUSTED_INPUT` | Unauthenticated ingress triggers: `webhook`, `formTrigger`, `chatTrigger`, `emailReadImap`. |
| **Credentials & Secrets** | `CREDENTIAL` | Direct dereference of sensitive environment variables (`$env.API_KEY`, `$env.TOKEN`, `$env.SECRET`, `$env.PASSWORD`). |
| **Personally Identifiable Info** | `PII` | Attributes containing sensitive PII signatures: `password`, `ssn`, `social_security`, `credit_card`, `cvv`, `auth_token`. |
| **AI Generated Content** | `AI_GENERATED` | Outputs produced by non-deterministic generative models: `@n8n/n8n-nodes-langchain.agent`, `chainLlm`, `openAi`, `anthropic`, `ollama`. |

### 2.2 Dangerous & Sensitive Sinks (`SinkType`)

| Category | Identifier | Description & Node Signatures |
| :--- | :--- | :--- |
| **External Network** | `EXTERNAL_NETWORK` | Outbound HTTP and REST APIs: `httpRequest`, `graphql`, `respondToWebhook`. |
| **Messaging Exfiltration** | `MESSAGING` | Outbound communication channels: `slack`, `telegram`, `discord`, `emailSend`, `gmail`, `twilio`. |
| **Privileged Execution** | `PRIVILEGED_EXECUTION` | System shell command or code interpreters: `executeCommand`, `code`, `function`, `ssh`. |
| **Database Mutation** | `DATABASE_MUTATION` | State-altering persistence queries: `postgres`, `mysql`, `mongodb`, `redis`, `supabase` (insert, update, delete). |

### 2.3 Sanitizers & Neutralizers (`SanitizerType`)

| Mechanism | Identifier | Neutralized Taints | Operating Semantics |
| :--- | :--- | :--- | :--- |
| **Cryptographic Masking** | `CRYPTO_HASH` | `PII`, `CREDENTIAL` | `n8n-nodes-base.crypto` performing one-way hashing (SHA-256) or AES encryption. |
| **Conditional Guard** | `CONDITIONAL_GUARD` | `UNTRUSTED_INPUT`, `AI_GENERATED` | `n8n-nodes-base.if`, `switch`, `filter` evaluating validation expressions before downstream action. |
| **Explicit Projection** | `EXPLICIT_PROJECTION` | `PII`, `CREDENTIAL`, `UNTRUSTED_INPUT` | `n8n-nodes-base.set` configured with `keepOnlySet: true`, discarding unprojected attributes. |
| **Custom Sanitization** | `CUSTOM_TRANSFORM` | All | `n8n-nodes-base.code` or `function` nodes implementing explicit cleansing, regex stripping, or validation routines. |

---

## 3. Propagation & Reachability Algorithms

FlowLint resolves taint propagation across two distinct coupling modes:

1. **Control-Flow Reachability (Graph Traversal)**:
   - Traverses the directed execution multigraph $\mathcal{G} = (\mathcal{V}, \mathcal{E})$ constructed from `"main"` connection slots.
   - For any source $s \in \mathcal{V}$ and sink $t \in \mathcal{V}$, computes the shortest directed path $\Pi = [s, v_1, \dots, t]$.
   - Every intermediate node $v \in \Pi \setminus \{s, t\}$ is inspected by `inspect_node_sanitizer(v, taint_type)`. If an applicable sanitizer exists, the chain is marked $\sigma = \text{Sanitized}$ and suppressed from alert generation.
2. **Implicit Expression Dereferencing (Data-Flow Coupling)**:
   - n8n workflows allow nodes to bypass sequential graph edges using expressions:
     - `$('SourceNode').item.json.sensitive_field`
     - `$node["SourceNode"].json.sensitive_field`
   - FlowLint extracts cross-node AST references using `extract_node_references_from_parameters()`. If a sink $t$ directly reads from a source $s$ without an intermediate node, an immediate cross-node taint edge is established.
3. **Self-Contained Taint**:
   - If a sink node $t$ directly accesses sensitive environment secrets (`$env.SECRET`) or defines PII within its own parameters without prior sanitization, a localized taint chain $\Pi = [t]$ is flagged.

---

## 4. Academic Traceability & SARIF Export

To support thesis viva defense and reproducible empirical benchmarking, every detected taint chain provides an auditable `TaintChain` data structure:

```json
{
  "taint_type": "UNTRUSTED_INPUT",
  "source": {
    "node_name": "Webhook Trigger",
    "node_type": "n8n-nodes-base.webhook",
    "description": "External untrusted ingress trigger: Webhook Trigger (n8n-nodes-base.webhook)"
  },
  "sink": {
    "node_name": "Execute Script",
    "node_type": "n8n-nodes-base.executeCommand",
    "sink_type": "PRIVILEGED_EXECUTION"
  },
  "path": ["Webhook Trigger", "Execute Script"],
  "is_sanitized": false,
  "sanitizers_checked": [],
  "trace": [
    {
      "node_name": "Webhook Trigger",
      "node_type": "n8n-nodes-base.webhook",
      "step_type": "source"
    },
    {
      "node_name": "Execute Script",
      "node_type": "n8n-nodes-base.executeCommand",
      "step_type": "sink"
    }
  ]
}
```

When exported via `flowlint scan --format sarif` or `flowlint dataflow --format sarif`, taint flows are serialized strictly according to the OASIS SARIF v2.1.0 standard.

---

## 5. CLI Usage Examples

### 5.1 Standalone Taint Propagation Analysis
```bash
# Analyze a workflow and display tabular taint propagation summary
flowlint dataflow data/clean/workflow_123.json

# Include neutralized/sanitized chains for audit verification
flowlint dataflow data/clean/workflow_123.json --include-sanitized

# Export detailed JSON provenance trace
flowlint dataflow data/clean/workflow_123.json --format json --output taint_report.json
```

### 5.2 Integrated Full-Spectrum Scan
```bash
# Execute D01-D12 rules with deep dataflow analysis enabled
flowlint scan data/clean/workflow_123.json --dataflow

# Scan entire directory and export SARIF report
flowlint scan data/clean/ --dataflow --format sarif --output sarif_findings.json
```
