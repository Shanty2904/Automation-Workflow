"""Identification of taint sources within an n8n workflow.

Taint sources include:
1. Untrusted ingress triggers (Webhooks, Chat triggers, Form submissions)
2. Credential and secret declarations (hardcoded API tokens, $env secrets)
3. PII field definitions ($json.password, $json.ssn, credit cards)
4. AI/LLM generation nodes (LangChain agents, LLM chains, OpenAI, Anthropic)
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Set

from flowlint.dataflow.models import TaintSource, TaintType
from flowlint.parser.expressions import (
    extract_all_expressions,
    extract_env_vars_from_parameters,
)
from flowlint.parser.graph import NodeCategory, WorkflowGraph, categorize_node
from flowlint.parser.models import Node, Workflow

# Regex patterns for detecting PII and sensitive fields
PII_PATTERNS = [
    re.compile(r"(password|passwd|pwd)", re.IGNORECASE),
    re.compile(r"(ssn|social_security|national_id)", re.IGNORECASE),
    re.compile(r"(credit_card|card_number|cvv|cvc)", re.IGNORECASE),
    re.compile(r"(auth_token|secret_key|api_secret)", re.IGNORECASE),
]

# Sensitive environment variable naming patterns
ENV_SECRET_PATTERN = re.compile(r"(SECRET|KEY|TOKEN|PASSWORD|PWD|AUTH|CREDENTIAL|PRIVATE)", re.IGNORECASE)

# Untrusted trigger types
UNTRUSTED_TRIGGER_SUBSTRINGS = (
    "webhook",
    "formtrigger",
    "chattrigger",
    "emailreadimap",
    "gmailtrigger",
    "telegramtrigger",
    "slacktrigger",
)

# AI / LLM node substrings
AI_NODE_SUBSTRINGS = (
    "agent",
    "chainllm",
    "openai",
    "anthropic",
    "ollama",
    "cohere",
    "awsbedrock",
    "googlegemini",
    "groq",
)


def extract_pii_fields(text: str) -> Set[str]:
    """Find sensitive field identifiers within a text or expression."""
    detected: Set[str] = set()
    for pattern in PII_PATTERNS:
        match = pattern.search(text)
        if match:
            detected.add(match.group(0))
    return detected


def find_taint_sources(workflow: Workflow, graph: WorkflowGraph) -> List[TaintSource]:
    """Discover all taint sources across the workflow nodes."""
    sources: List[TaintSource] = []

    for node in workflow.nodes:
        if node.disabled or node.is_sticky_note:
            continue

        t_lower = node.type.lower()
        node_cat = categorize_node(node)

        # 1. Untrusted Ingress Triggers
        if node_cat == NodeCategory.TRIGGER or any(trig in t_lower for trig in UNTRUSTED_TRIGGER_SUBSTRINGS):
            if any(untrusted in t_lower for untrusted in UNTRUSTED_TRIGGER_SUBSTRINGS):
                sources.append(
                    TaintSource(
                        node_name=node.name,
                        node_type=node.type,
                        taint_type=TaintType.UNTRUSTED_INPUT,
                        description=f"External untrusted ingress trigger: {node.name} ({node.type})",
                    )
                )

        # 2. AI / LLM Generation Nodes
        if node_cat in (NodeCategory.AI_AGENT, NodeCategory.AI_SUBGRAPH) or any(
            ai_kw in t_lower for ai_kw in AI_NODE_SUBSTRINGS
        ):
            # Only consider output-generating nodes (agents, chains, models)
            if any(kw in t_lower for kw in ("agent", "chain", "model", "openai", "anthropic", "ollama")):
                sources.append(
                    TaintSource(
                        node_name=node.name,
                        node_type=node.type,
                        taint_type=TaintType.AI_GENERATED,
                        description=f"AI/LLM generation output: {node.name} ({node.type})",
                    )
                )

        # 3. Credentials & Secrets ($env secrets or hardcoded tokens)
        env_vars = extract_env_vars_from_parameters(node.parameters)
        for env_var in env_vars:
            if ENV_SECRET_PATTERN.search(env_var):
                sources.append(
                    TaintSource(
                        node_name=node.name,
                        node_type=node.type,
                        taint_type=TaintType.CREDENTIAL,
                        parameter_key=None,
                        field_name=f"$env.{env_var}",
                        description=f"Secret environment variable dereference: $env.{env_var}",
                    )
                )

        # 4. PII and Sensitive Attribute dereferences / assignments
        exprs = extract_all_expressions(node.parameters)
        for expr in exprs:
            detected_pii = extract_pii_fields(expr)
            for pii_field in detected_pii:
                sources.append(
                    TaintSource(
                        node_name=node.name,
                        node_type=node.type,
                        taint_type=TaintType.PII,
                        field_name=pii_field,
                        description=f"PII attribute dereference: '{pii_field}' in expression parameter",
                    )
                )

        # Also inspect Set node values directly for declared sensitive variables
        if "set" in t_lower:
            _scan_set_node_for_sensitive_fields(node, sources)

    return sources


def _scan_set_node_for_sensitive_fields(node: Node, sources: List[TaintSource]) -> None:
    """Detect sensitive field assignments in Set node parameter structures."""
    params = node.parameters or {}
    
    # Legacy Set: parameters.values.string = [ { name: "password", value: "..." } ]
    values_dict = params.get("values", {})
    if isinstance(values_dict, dict):
        for val_type, items in values_dict.items():
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict):
                        var_name = str(item.get("name", ""))
                        detected = extract_pii_fields(var_name)
                        for d in detected:
                            sources.append(
                                TaintSource(
                                    node_name=node.name,
                                    node_type=node.type,
                                    taint_type=TaintType.PII,
                                    field_name=var_name,
                                    description=f"Sensitive field created in Set node: '{var_name}'",
                                )
                            )

    # Modern Set: parameters.assignments.assignments = [ { name: "password", value: "..." } ]
    assignments = params.get("assignments", {}).get("assignments", [])
    if isinstance(assignments, list):
        for item in assignments:
            if isinstance(item, dict):
                var_name = str(item.get("name", ""))
                detected = extract_pii_fields(var_name)
                for d in detected:
                    sources.append(
                        TaintSource(
                            node_name=node.name,
                            node_type=node.type,
                            taint_type=TaintType.PII,
                            field_name=var_name,
                            description=f"Sensitive field assigned in Set node: '{var_name}'",
                        )
                    )
