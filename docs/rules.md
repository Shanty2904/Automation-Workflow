# FlowLint Defect Rules Catalog & Rationale (`docs/rules.md`)

This document provides the formal academic specification, detection mechanics, fix guidelines, and known empirical trade-offs (false-positive and false-negative risks) for the D01–D12 static analysis rules.

---

## Summary of Defect Classes

| Rule ID | Defect Class Name | Severity | Primary Target |
| :--- | :--- | :--- | :--- |
| **D01** | No error handling | `HIGH` | Workflows without global handler and risky actions without retries |
| **D02** | Hardcoded secrets | `CRITICAL` | Parameters containing high-entropy tokens or known credential signatures |
| **D03** | Mutating HTTP without retry/idempotency | `MEDIUM` | `POST`/`PUT`/`PATCH`/`DELETE` HTTP Request nodes |
| **D04** | Unguarded Webhook trigger | `HIGH` | Webhooks with `authentication: none` lacking downstream dedup |
| **D05** | Orphan or unreachable nodes | `LOW` / `MED` | Non-trigger nodes with in-degree 0 or workflows missing triggers |
| **D06** | Loops/cycles with no exit condition | `HIGH` | Graph cycles lacking bounded batch nodes or external exit branches |
| **D07** | Unguarded LLM-to-action path | `HIGH` | LangChain AI nodes connected to mutating external actions without validation |
| **D08** | Sensitive data flow to external sink | `HIGH` | PII or credential fields dereferenced in external communication sinks |
| **D09** | Risky Code-node patterns | `CRITICAL` | Code nodes calling `eval()`, `child_process`, `fs`, `subprocess`, etc. |
| **D10** | Unknown node types or invalid typeVersion | `MEDIUM` | Unregistered package identifiers or corrupted non-positive versions |
| **D11** | Disabled nodes on an active path | `LOW` | Nodes with `disabled: true` blocking active execution paths |
| **D12** | Broken expression references | `MEDIUM` | Expressions referencing non-existent nodes (`$node['...']` or `$('...')`) |

---

## Detailed Rule Specifications

### D01: No Error Handling
- **Rationale**: In visual automation systems, unmonitored workflows execute asynchronously. Transient network blips or temporary API downtime cause unhandled executions to fail silently or abandon critical transactional state.
- **Detection Logic**: Checks if `workflow.has_global_error_handler` is false (no `settings.errorWorkflow` and no active `errorTrigger` node). If false, flags any network or mutating action node that lacks `retryOnFail: true` or `onError` recovery.
- **Suggested Fix**: Add `settings.errorWorkflow`, insert an `errorTrigger` node, or configure `retryOnFail: true` on the flagged action.
- **False-Positive Risks**: Internal idempotent tasks (e.g. read-only local scraping) where dropped runs are harmless.
- **False-Negative Risks**: Workflows with a dummy `errorWorkflow` that does not actually alert anyone or handle failures.

---

### D02: Hardcoded Secrets
- **Rationale**: Storing raw API tokens, passwords, or bearer keys in parameters leaks credentials in export files, git commits, and community templates.
- **Detection Logic**: Scans parameter strings against known token signatures (Bearer, GitHub, Stripe, AWS, Slack, RSA Private Keys) and Shannon entropy ($H \ge 3.8$, length $\ge 20$) on sensitive parameter names, while skipping expressions (`={{ ... }}`) and standard placeholders.
- **Suggested Fix**: Move the literal secret to an n8n Credential object or reference an environment variable (`$env.VAR`).
- **False-Positive Risks**: Long random nonces, hashed fixture IDs, or mock test tokens in test environments.
- **False-Negative Risks**: Low-entropy human-chosen passwords (e.g. `admin123`) or split strings concatenated across multiple parameters.

---

### D03: Mutating HTTP Without Retry or Idempotency Safeguard
- **Rationale**: `POST`, `PUT`, `PATCH`, and `DELETE` requests alter external system state. Under transient connection drops, absence of retries causes lost records; retrying without idempotency headers causes duplicate charges or entity creation.
- **Detection Logic**: Identifies `n8n-nodes-base.httpRequest` with mutating methods that lack both `retryOnFail: true` and idempotency headers (`Idempotency-Key`, `X-Idempotency-Key`, `Client-Request-Id`).
- **Suggested Fix**: Configure `retryOnFail: true` with `maxTries: 3` and add an `Idempotency-Key` header.
- **False-Positive Risks**: Non-idempotent endpoints that explicitly reject retries or lack idempotency support.
- **False-Negative Risks**: Custom HTTP wrappers or community nodes that send HTTP requests under non-standard node types.

---

### D04: Unguarded Webhook Trigger
- **Rationale**: Exposed webhooks without authentication can be spammed, invoked by unauthorized actors, or subjected to replay attacks.
- **Detection Logic**: Identifies webhook triggers with `authentication: "none"` (or unset) where no downstream successor node performs deduplication, rate-limiting, or token verification.
- **Suggested Fix**: Enable webhook authentication (e.g. `headerAuth`, `basicAuth`) or add an explicit deduplication node downstream.
- **False-Positive Risks**: Webhooks behind an external reverse proxy (e.g. Cloudflare, API Gateway) that handles auth before forwarding.
- **False-Negative Risks**: Webhooks with weak or easily guessed query parameter passwords not recognized as standard auth.

---

### D05: Orphan or Unreachable Nodes
- **Rationale**: Disconnected nodes increase cognitive clutter, confuse maintainers, and often represent abandoned or incomplete business logic. Workflows without triggers cannot run automatically.
- **Detection Logic**: Checks for non-sticky nodes with in-degree 0 that are not triggers, and verifies the workflow has at least one active trigger.
- **Suggested Fix**: Connect the node into the execution path or delete it.
- **False-Positive Risks**: Draft nodes intentionally left on canvas for debugging or manual testing.
- **False-Negative Risks**: Nodes connected into dead-end branches that execute but produce no useful outcome.

---

### D06: Loops/Cycles with No Reachable Exit Condition
- **Rationale**: Visual workflows that loop backward without termination conditions can lock worker processes and consume infinite resources.
- **Detection Logic**: Computes graph simple cycles via `networkx.simple_cycles`. Flags cycles that lack bounded loop constructs (`SplitInBatches`) and have no branch exiting the cycle.
- **Suggested Fix**: Insert a `SplitInBatches` node or an `IF` condition with an external exit branch.
- **False-Positive Risks**: Loops governed by external state (e.g. polling until an external DB row status changes) where the exit condition is inside an HTTP response.
- **False-Negative Risks**: Complex nested cycles where an exit exists theoretically but is unreachable due to upstream conditions.

---

### D07: Unguarded LLM-to-Action Path
- **Rationale**: Non-deterministic AI/LLM outputs can hallucinate parameters or generate unintended inputs. Pipelining LLM output directly into mutating sinks (sending emails, modifying databases) without human approval or validation risks automated damage.
- **Detection Logic**: Traces execution paths from `@n8n/n8n-nodes-langchain` nodes to action sinks. Flags any path lacking an intermediate validation (`IF`, `Switch`, `Filter`) or approval (`Wait`) node.
- **Suggested Fix**: Add an `IF` validation node or a `Wait` node for human review before the action executes.
- **False-Positive Risks**: Read-only actions or internal AI pipelines where LLM responses are harmlessly logged.
- **False-Negative Risks**: LLM tool calls where the model invokes tools dynamically under an agent loop.

---

### D08: Sensitive Data Flow to External Sink
- **Rationale**: Directly piping unmasked user credentials or PII (passwords, SSNs, credit cards) to external webhooks or communication channels violates privacy regulations (GDPR, HIPAA, PCI-DSS).
- **Detection Logic**: Flags external sink nodes whose parameter expressions dereference sensitive field keywords (`password`, `ssn`, `credit_card`, `secret_key`).
- **Suggested Fix**: Mask or redact sensitive fields before transmission, or use encrypted channels.
- **False-Positive Risks**: Benign parameters named `password_reset_url` or `has_password`.
- **False-Negative Risks**: Obfuscated or non-English field names (e.g. `mot_de_passe`, `pass`).

---

### D09: Risky Code-Node Patterns
- **Rationale**: Custom Code nodes run inside the n8n execution environment. Dynamic evaluation (`eval`, `new Function`) or system process execution (`child_process`, `subprocess`, `os.system`) can allow arbitrary host takeover.
- **Detection Logic**: Scans JavaScript and Python code blocks for dangerous API calls and process spawning.
- **Suggested Fix**: Replace dynamic evaluation with typed transformations or standard built-in nodes.
- **False-Positive Risks**: Benign comments containing the word `eval` or `process`.
- **False-Negative Risks**: Obfuscated code execution (e.g. `globalThis['ev' + 'al'](...)`).

---

### D10: Unknown Node Types or Invalid TypeVersion
- **Rationale**: Workflows synthesized by LLMs or migrated between incompatible versions frequently contain non-existent node types or broken version numbers that fail to instantiate on workflow load.
- **Detection Logic**: Validates package format (`n8n-nodes-base.*` or `@n8n/n8n-nodes-langchain.*`) and verifies `typeVersion` is a positive number $\ge 1$.
- **Suggested Fix**: Correct the package identifier or update `typeVersion` to a valid integer.
- **False-Positive Risks**: Custom private community nodes installed in enterprise on-premise instances.
- **False-Negative Risks**: Syntactically valid node names that are deprecated or unsupported in specific n8n versions.

---

### D11: Disabled Nodes on an Active Path
- **Rationale**: Disabling an intermediate node in an active chain silently severs data propagation to downstream consumers, often leaving pipelines partially executed.
- **Detection Logic**: Identifies nodes with `disabled: true` that have both active upstream inputs and active downstream consumers.
- **Suggested Fix**: Re-enable the node or rewire connections directly from predecessor to successor.
- **False-Positive Risks**: Intentional temporary maintenance bypass where the operator expects downstream execution to halt.
- **False-Negative Risks**: Disabled nodes on branching paths that only affect conditional execution.

---

### D12: Broken Expression References
- **Rationale**: Expressions referencing `$node["Old Name"]` or `$('Old Name')` fail with runtime errors when nodes are renamed, deleted, or imported without dependencies.
- **Detection Logic**: Extracts all referenced node names from parameter expressions and flags references to names not present in `workflow.node_map`.
- **Suggested Fix**: Update expression references to match existing node names.
- **False-Positive Risks**: Dynamic expressions where node names are constructed at runtime (e.g. `$node[variable].json`).
- **False-Negative Risks**: References to valid node names whose output schema does not actually contain the requested property.
