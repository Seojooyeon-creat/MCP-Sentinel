"""mcp-sentinel: detect tool poisoning in MCP tool definitions."""

from mcp_sentinel.hybrid import HybridScanner
from mcp_sentinel.llm_classifier import LLMClassifier, LLMVerdict
from mcp_sentinel.scanner import (
    CLEAN,
    HIGH,
    LOW,
    MEDIUM,
    Finding,
    Scanner,
    collect_descriptions,
    risk_level,
    run_rules,
)

__all__ = [
    "CLEAN",
    "LOW",
    "MEDIUM",
    "HIGH",
    "Finding",
    "Scanner",
    "HybridScanner",
    "LLMClassifier",
    "LLMVerdict",
    "collect_descriptions",
    "run_rules",
    "risk_level",
    "__version__",
]
__version__ = "0.1.0"
