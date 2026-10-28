"""Data models for data-flow and taint analysis in n8n workflows.

Represents taint sources, sinks, sanitizers, and complete source-to-sink
propagation chains with audit-ready evidence traces.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from flowlint.models import Finding, Severity


class TaintType(str, Enum):
    """Categorization of tainted or sensitive information."""
    CREDENTIAL = "CREDENTIAL"           # Hardcoded secrets, auth tokens, API keys
    PII = "PII"                         # Personally Identifiable Information (passwords, SSNs, credit cards)
    UNTRUSTED_INPUT = "UNTRUSTED_INPUT" # External triggers (webhooks, chat, unauthenticated forms)
    AI_GENERATED = "AI_GENERATED"       # Output from LLM agents / chains (prompt injection risk, hallucinations)


class SinkType(str, Enum):
    """Categorization of dangerous or external sink destinations."""
    EXTERNAL_NETWORK = "EXTERNAL_NETWORK"       # HTTP requests, external API calls
    MESSAGING = "MESSAGING"                     # Slack, Telegram, Email, Discord
    PRIVILEGED_EXECUTION = "PRIVILEGED_EXECUTION" # CLI command execution, dynamic script evaluation
    DATABASE_MUTATION = "DATABASE_MUTATION"     # SQL/NoSQL write, update, delete operations


class SanitizerType(str, Enum):
    """Mechanisms that eliminate, validate, or neutralize taint."""
    CRYPTO_HASH = "CRYPTO_HASH"                 # Cryptographic hashing / encryption
    CONDITIONAL_GUARD = "CONDITIONAL_GUARD"     # Intervening IF / Switch / Filter node
    EXPLICIT_PROJECTION = "EXPLICIT_PROJECTION" # Set node with keepOnlySet or field stripping
    CUSTOM_TRANSFORM = "CUSTOM_TRANSFORM"       # Code / Function node with sanitization logic


class TaintSource(BaseModel):
    """Point of origin for tainted or sensitive data."""
    node_name: str
    node_type: str
    taint_type: TaintType
    parameter_key: Optional[str] = None
    field_name: Optional[str] = None
    description: str


class TaintSink(BaseModel):
    """Sink where untrusted or sensitive data triggers potential vulnerabilities."""
    node_name: str
    node_type: str
    sink_type: SinkType
    parameter_key: Optional[str] = None
    description: str


class TaintSanitizer(BaseModel):
    """Intervening node or operation neutralizing taint."""
    node_name: str
    node_type: str
    sanitizer_type: SanitizerType
    description: str


class TaintTraceStep(BaseModel):
    """Individual step in a provenance trace."""
    node_name: str
    node_type: str
    step_type: str  # "source", "propagation", "sanitizer", "sink"
    detail: Optional[str] = None


class TaintChain(BaseModel):
    """Complete provenance trace of data flowing from a source to a sink."""
    source: TaintSource
    sink: TaintSink
    taint_type: TaintType
    path: List[str] = Field(default_factory=list)
    trace_steps: List[TaintTraceStep] = Field(default_factory=list)
    is_sanitized: bool = False
    sanitizers: List[TaintSanitizer] = Field(default_factory=list)
    expression_dereference: Optional[str] = None

    def to_finding(self, rule_id: Optional[str] = None) -> Finding:
        """Convert an unsanitized taint chain into a standardized FlowLint Finding."""
        # Determine appropriate rule ID and severity
        if rule_id is None:
            if self.taint_type == TaintType.AI_GENERATED and self.sink.sink_type in (
                SinkType.PRIVILEGED_EXECUTION,
                SinkType.DATABASE_MUTATION,
                SinkType.EXTERNAL_NETWORK,
            ):
                rule_id = "D07"
                severity = Severity.HIGH
            elif self.taint_type in (TaintType.PII, TaintType.CREDENTIAL):
                rule_id = "D08"
                severity = Severity.HIGH
            elif self.taint_type == TaintType.UNTRUSTED_INPUT and self.sink.sink_type == SinkType.PRIVILEGED_EXECUTION:
                rule_id = "D09"
                severity = Severity.CRITICAL
            else:
                rule_id = "D08"
                severity = Severity.MEDIUM
        else:
            severity = Severity.HIGH

        path_repr = " -> ".join(self.path) if self.path else f"{self.source.node_name} ~> {self.sink.node_name}"
        expr_info = f" via expression '{self.expression_dereference}'" if self.expression_dereference else ""

        message = (
            f"Taint propagation ({self.taint_type.value}): Data from source '{self.source.node_name}' "
            f"flows into sink '{self.sink.node_name}' ({self.sink.sink_type.value}){expr_info} "
            f"without intervening sanitization along path [{path_repr}]."
        )

        evidence: Dict[str, Any] = {
            "taint_type": self.taint_type.value,
            "source": self.source.model_dump(),
            "sink": self.sink.model_dump(),
            "path": self.path,
            "expression_dereference": self.expression_dereference,
            "is_sanitized": self.is_sanitized,
            "sanitizers_checked": [s.model_dump() for s in self.sanitizers],
            "trace": [t.model_dump() for t in self.trace_steps],
        }

        # Suggested remediation hint based on taint and sink types
        if self.taint_type == TaintType.AI_GENERATED:
            hint = "Introduce an IF approval node, human-in-the-loop validation, or strict schema filtering before invoking external actions."
        elif self.taint_type in (TaintType.PII, TaintType.CREDENTIAL):
            hint = "Redact sensitive attributes using a Crypto hashing node or a Set node with explicit field projection (keepOnlySet) before reaching the sink."
        else:
            hint = "Validate and sanitize input parameters using conditional routing (IF/Switch) or type validation before privileged execution."

        return Finding(
            rule_id=rule_id,
            severity=severity,
            node_name=self.sink.node_name,
            node_id=None,
            message=message,
            evidence=evidence,
            location_path=f"/nodes/{self.sink.node_name}/parameters",
            suggested_fix_hint=hint,
        )
