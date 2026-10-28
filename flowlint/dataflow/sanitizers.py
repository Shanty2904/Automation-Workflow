"""Identification and classification of sanitizers in n8n workflows.

Sanitizers neutralize or validate tainted data along propagation paths:
1. CRYPTO_HASH: Cryptographic nodes (hashing, encryption) masking secrets/PII.
2. CONDITIONAL_GUARD: Conditional routing nodes (IF, Switch, Filter) verifying data.
3. EXPLICIT_PROJECTION: Set nodes with keepOnlySet stripping undeclared fields.
4. CUSTOM_TRANSFORM: Code/Transform nodes with explicit cleansing or validation logic.
"""

from __future__ import annotations

from typing import Optional

from flowlint.dataflow.models import SanitizerType, TaintSanitizer, TaintType
from flowlint.parser.models import Node


def inspect_node_sanitizer(node: Node, taint_type: TaintType) -> Optional[TaintSanitizer]:
    """Determine if a given intermediate node acts as a sanitizer for the specified taint type."""
    if node.disabled or node.is_sticky_note:
        return None

    t_lower = node.type.lower()
    params = node.parameters or {}

    # 1. Cryptographic hashing / encryption
    if "crypto" in t_lower:
        action = str(params.get("action", "")).lower()
        op = str(params.get("operation", "")).lower()
        # Crypto sanitizes PII and Credentials by hashing or encrypting
        if taint_type in (TaintType.PII, TaintType.CREDENTIAL):
            return TaintSanitizer(
                node_name=node.name,
                node_type=node.type,
                sanitizer_type=SanitizerType.CRYPTO_HASH,
                description=f"Cryptographic node '{node.name}' hashes/encrypts sensitive payload.",
            )

    # 2. Conditional Guards (IF, Switch, Filter)
    if any(guard in t_lower for guard in ("if", "switch", "filter")):
        # Conditional guards sanitize untrusted input or AI generated payloads by enforcing branch conditions
        if taint_type in (TaintType.UNTRUSTED_INPUT, TaintType.AI_GENERATED):
            return TaintSanitizer(
                node_name=node.name,
                node_type=node.type,
                sanitizer_type=SanitizerType.CONDITIONAL_GUARD,
                description=f"Conditional guard node '{node.name}' evaluates branch validation conditions.",
            )

    # 3. Explicit Projection in Set node
    if "set" in t_lower:
        # Check if keepOnlySet is enabled
        keep_only_set = False
        if params.get("keepOnlySet") is True:
            keep_only_set = True
        options = params.get("options", {})
        if isinstance(options, dict) and (options.get("keepOnlySet") is True or options.get("dotNotation") is False):
            keep_only_set = True

        if keep_only_set and taint_type in (TaintType.PII, TaintType.CREDENTIAL, TaintType.UNTRUSTED_INPUT):
            return TaintSanitizer(
                node_name=node.name,
                node_type=node.type,
                sanitizer_type=SanitizerType.EXPLICIT_PROJECTION,
                description=f"Set node '{node.name}' uses explicit projection (keepOnlySet=True) to prune incoming attributes.",
            )

    # 4. Code / Function with explicit sanitization patterns
    if any(code_node in t_lower for code_node in ("code", "function")):
        js_code = str(params.get("jsCode", "") or params.get("functionCode", "")).lower()
        if any(kw in js_code for kw in ("sanitize", "mask", "crypto", "hash", "validate", "replace", "delete")):
            return TaintSanitizer(
                node_name=node.name,
                node_type=node.type,
                sanitizer_type=SanitizerType.CUSTOM_TRANSFORM,
                description=f"Code node '{node.name}' contains data cleansing or validation logic.",
            )

    return None
