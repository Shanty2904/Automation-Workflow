"""Identification of sensitive or dangerous sinks in an n8n workflow.

Sinks are nodes where tainted data can cause security vulnerabilities:
1. EXTERNAL_NETWORK: HttpRequest, external API calls, outgoing webhooks.
2. MESSAGING: Slack, Discord, Telegram, Email, Gmail.
3. PRIVILEGED_EXECUTION: ExecuteCommand, Code/Function evaluation.
4. DATABASE_MUTATION: Postgres, MySQL, MongoDB, Redis write/update operations.
"""

from __future__ import annotations

from typing import List

from flowlint.dataflow.models import SinkType, TaintSink
from flowlint.parser.graph import WorkflowGraph
from flowlint.parser.models import Node, Workflow

NETWORK_SINKS = (
    "httprequest",
    "respondtowebhook",
    "webhookresponse",
    "graphql",
    "http",
)

MESSAGING_SINKS = (
    "slack",
    "telegram",
    "discord",
    "emailsend",
    "gmail",
    "sendgrid",
    "microsoftteams",
    "mattermost",
    "whatsapp",
    "twilio",
)

PRIVILEGED_EXECUTION_SINKS = (
    "executecommand",
    "code",
    "function",
    "ssh",
)

DATABASE_SINKS = (
    "postgres",
    "mysql",
    "mongodb",
    "redis",
    "supabase",
    "microsoftsql",
    "mariadb",
    "dynamodb",
)

# Operations indicating database mutations (write/update/delete)
MUTATION_OPERATIONS = (
    "insert",
    "update",
    "delete",
    "upsert",
    "executequery",
    "create",
    "write",
)


def is_database_mutation(node: Node) -> bool:
    """Check if a database node performs a mutating operation."""
    params = node.parameters or {}
    op = str(params.get("operation", "")).lower()
    action = str(params.get("action", "")).lower()

    if any(m in op or m in action for m in MUTATION_OPERATIONS):
        return True

    # If query parameter contains SQL mutation keywords
    query = str(params.get("query", "")).lower()
    if query and any(kw in query for kw in ("insert", "update", "delete", "drop", "alter")):
        return True

    # If operation is not specified, default to assuming potential mutation if it is a DB node
    return True


def find_taint_sinks(workflow: Workflow, graph: WorkflowGraph) -> List[TaintSink]:
    """Discover all candidate sinks across workflow nodes."""
    sinks: List[TaintSink] = []

    for node in workflow.nodes:
        if node.disabled or node.is_sticky_note:
            continue

        t_lower = node.type.lower()

        # 1. Privileged Execution Sinks
        if any(priv in t_lower for priv in PRIVILEGED_EXECUTION_SINKS):
            sinks.append(
                TaintSink(
                    node_name=node.name,
                    node_type=node.type,
                    sink_type=SinkType.PRIVILEGED_EXECUTION,
                    description=f"Privileged execution node: {node.name} ({node.type})",
                )
            )
            continue

        # 2. Database Mutation Sinks
        if any(db in t_lower for db in DATABASE_SINKS):
            if is_database_mutation(node):
                sinks.append(
                    TaintSink(
                        node_name=node.name,
                        node_type=node.type,
                        sink_type=SinkType.DATABASE_MUTATION,
                        description=f"Database mutation node: {node.name} ({node.type})",
                    )
                )
                continue

        # 3. Messaging Sinks
        if any(msg in t_lower for msg in MESSAGING_SINKS):
            sinks.append(
                TaintSink(
                    node_name=node.name,
                    node_type=node.type,
                    sink_type=SinkType.MESSAGING,
                    description=f"External messaging/communication sink: {node.name} ({node.type})",
                )
            )
            continue

        # 4. External Network Sinks
        if any(net in t_lower for net in NETWORK_SINKS):
            if "trigger" not in t_lower and t_lower != "n8n-nodes-base.webhook":
                sinks.append(
                    TaintSink(
                        node_name=node.name,
                        node_type=node.type,
                        sink_type=SinkType.EXTERNAL_NETWORK,
                        description=f"External network/API sink: {node.name} ({node.type})",
                    )
                )

    return sinks
