"""Expression parsing and reference extraction for n8n parameters.

Extracts referenced nodes, variables, and property accesses from n8n expression syntaxes:
- Old node syntax: $node["NodeName"].json.property or $node.NodeName.json.property
- Modern v1 syntax: $('NodeName').item.json.property or $("NodeName").first().json.property
- Context variables: $json.property, $env.VAR, $workflow.id
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Set


# Regex to detect n8n expression wrapper ={{ ... }} or {{ ... }}
EXPR_BLOCK_PATTERN = re.compile(r"\{\{(.*?)\}\}", re.DOTALL)

# Regex patterns to extract node name references
NODE_BRACKET_PATTERN = re.compile(r'\$node\[["\']([^"\']+)["\']\]')
NODE_DOT_PATTERN = re.compile(r'\$node\.([a-zA-Z0-9_\-]+)')
MODERN_NODE_PATTERN = re.compile(r"\$\(['\"]([^'\"]+)['\"]\)")

# Regex for property access on json or node
JSON_PROP_PATTERN = re.compile(r'\$json(?:\[["\']([^"\']+)["\']\]|\.([a-zA-Z0-9_]+))')
ENV_VAR_PATTERN = re.compile(r'\$env(?:\[["\']([^"\']+)["\']\]|\.([a-zA-Z0-9_]+))')


def extract_all_expressions(obj: Any) -> List[str]:
    """Recursively traverse a dictionary/list to find all string expressions."""
    expressions: List[str] = []
    if isinstance(obj, str):
        if "{{" in obj and "}}" in obj:
            matches = EXPR_BLOCK_PATTERN.findall(obj)
            expressions.extend(matches)
    elif isinstance(obj, dict):
        for val in obj.values():
            expressions.extend(extract_all_expressions(val))
    elif isinstance(obj, list):
        for item in obj:
            expressions.extend(extract_all_expressions(item))
    return expressions


def extract_referenced_node_names(expression: str) -> Set[str]:
    """Extract all node names referenced within a single expression string."""
    referenced: Set[str] = set()

    for match in NODE_BRACKET_PATTERN.findall(expression):
        referenced.add(match)

    for match in MODERN_NODE_PATTERN.findall(expression):
        referenced.add(match)

    for match in NODE_DOT_PATTERN.findall(expression):
        # Exclude reserved words or standard properties
        if match not in ("json", "item", "parameter", "context"):
            referenced.add(match)

    return referenced


def extract_node_references_from_parameters(parameters: Dict[str, Any]) -> Set[str]:
    """Extract all node names referenced across all expressions in a node's parameters."""
    expressions = extract_all_expressions(parameters)
    referenced: Set[str] = set()
    for expr in expressions:
        referenced.update(extract_referenced_node_names(expr))
    return referenced


def extract_env_vars_from_parameters(parameters: Dict[str, Any]) -> Set[str]:
    """Extract all environment variable names referenced in expressions."""
    expressions = extract_all_expressions(parameters)
    env_vars: Set[str] = set()
    for expr in expressions:
        for match in ENV_VAR_PATTERN.findall(expr):
            var_name = match[0] or match[1]
            if var_name:
                env_vars.add(var_name)
    return env_vars
