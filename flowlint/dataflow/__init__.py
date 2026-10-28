"""FlowLint Dataflow & Taint Analysis Package.

Provides source-to-sink taint tracking across n8n workflow graphs and expressions,
with sanitizer detection and reproducible provenance auditing.
"""

from flowlint.dataflow.engine import DataFlowEngine
from flowlint.dataflow.models import (
    SanitizerType,
    SinkType,
    TaintChain,
    TaintSanitizer,
    TaintSink,
    TaintSource,
    TaintTraceStep,
    TaintType,
)
from flowlint.dataflow.sanitizers import inspect_node_sanitizer
from flowlint.dataflow.sinks import find_taint_sinks
from flowlint.dataflow.sources import find_taint_sources

__all__ = [
    "DataFlowEngine",
    "TaintType",
    "SinkType",
    "SanitizerType",
    "TaintSource",
    "TaintSink",
    "TaintSanitizer",
    "TaintTraceStep",
    "TaintChain",
    "find_taint_sources",
    "find_taint_sinks",
    "inspect_node_sanitizer",
]
