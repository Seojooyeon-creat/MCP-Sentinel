"""Two-stage hybrid scanner: fast regex first, LLM second opinion on the rest.

Stage 1 runs the regex rules on every description (fast, free). Stage 2 sends
*only* the descriptions that stage 1 judged clean to the LLM classifier -- so
anything regex already caught never costs an API call. The final verdict is the
union: a tool is risky if either stage flags it.

If the LLM classifier is unavailable (no API key / no package), stage 2 is
skipped entirely and the result is identical to the regex-only scanner.
"""

from __future__ import annotations

from mcp_sentinel.llm_classifier import LLMClassifier
from mcp_sentinel.scanner import Finding, collect_descriptions, risk_level, run_rules


class HybridScanner:
    """Regex scanner (stage 1) plus an LLM classifier (stage 2)."""

    def __init__(self, classifier: LLMClassifier | None = None):
        self.classifier = classifier if classifier is not None else LLMClassifier()

    @property
    def llm_available(self) -> bool:
        return self.classifier.available

    def scan_tool(self, tool: dict) -> tuple[list[Finding], str, int]:
        """Scan one tool.

        Returns ``(findings, risk_level, llm_calls)`` where ``llm_calls`` is how
        many descriptions were escalated to the LLM for this tool (0 when the
        classifier is unavailable).
        """
        tool_name = tool.get("name", "<unnamed>")
        findings: list[Finding] = []
        llm_calls = 0

        for json_path, text in collect_descriptions(tool):
            rule_findings = run_rules(tool_name, json_path, text)
            findings.extend(rule_findings)

            # Stage 2 only for descriptions the regex stage left clean.
            if rule_findings or not self.classifier.available:
                continue

            llm_calls += 1
            verdict = self.classifier.classify(text)
            if verdict is not None and verdict.verdict == "suspicious":
                findings.append(
                    Finding(
                        tool_name=tool_name,
                        rule_type="llm",
                        matched=verdict.reason[:160],
                        json_path=json_path,
                        message=f"LLM classifier flagged this description (confidence={verdict.confidence:.2f})",
                        severity="high" if verdict.confidence >= 0.5 else "medium",
                    )
                )

        return findings, risk_level(findings), llm_calls
