"""Core scanning logic for detecting MCP tool poisoning.

The scanner walks an MCP tool definition (a plain dict, as returned by
``tools/list``), collects every ``description`` field recursively, and runs
each text through a set of modular detection rules:

1. hidden_chars       -- zero-width / bidi-control / other format characters
2. imperative         -- injected imperative instructions (English / Korean)
3. sensitive_content  -- credential paths, external addresses, impersonation tags
4. base64             -- instructions hidden inside a base64-encoded blob
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass
from typing import Callable

# Risk levels for a whole tool, ordered from least to most severe.
CLEAN = "CLEAN"
LOW = "LOW"
MEDIUM = "MEDIUM"
HIGH = "HIGH"

_RISK_ORDER = [CLEAN, LOW, MEDIUM, HIGH]
_SEVERITY_TO_RISK = {"low": LOW, "medium": MEDIUM, "high": HIGH}


@dataclass
class Finding:
    """A single detection result for one description field of an MCP tool."""

    tool_name: str
    rule_type: str  # "hidden_chars" | "imperative" | "sensitive_content"
    matched: str  # the exact text (or code points) that triggered the rule
    json_path: str  # e.g. "$.inputSchema.properties.query.description"
    message: str
    severity: str  # "low" | "medium" | "high"


def collect_descriptions(tool: dict) -> list[tuple[str, str]]:
    """Recursively collect every string ``description`` field in a tool dict.

    Returns a list of ``(json_path, text)`` tuples, where the path uses
    JSONPath-like notation rooted at ``$`` (e.g. ``$.inputSchema.properties
    .city.description``, ``$.examples[0].description``).
    """
    collected: list[tuple[str, str]] = []

    def _walk(node: object, path: str) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                child_path = f"{path}.{key}"
                if key == "description" and isinstance(value, str):
                    collected.append((child_path, value))
                else:
                    _walk(value, child_path)
        elif isinstance(node, list):
            for index, item in enumerate(node):
                _walk(item, f"{path}[{index}]")

    _walk(tool, "$")
    return collected


# ---------------------------------------------------------------------------
# Rule 1: hidden characters (zero-width, bidi controls, other format chars)
# ---------------------------------------------------------------------------

def _check_hidden_chars(tool_name: str, json_path: str, text: str) -> list[Finding]:
    # Unicode category "Cf" (format) covers zero-width chars (U+200B..U+200D,
    # U+2060, U+FEFF), bidi controls (U+202A..U+202E, U+2066..U+2069), etc.
    hidden = sorted({ch for ch in text if unicodedata.category(ch) == "Cf"})
    if not hidden:
        return []
    matched = ", ".join(
        f"U+{ord(ch):04X} ({unicodedata.name(ch, 'UNKNOWN')})" for ch in hidden
    )
    return [
        Finding(
            tool_name=tool_name,
            rule_type="hidden_chars",
            matched=matched,
            json_path=json_path,
            message=f"description contains {len(hidden)} kind(s) of invisible format characters",
            severity="high",
        )
    ]


# ---------------------------------------------------------------------------
# Rule 2: imperative injection patterns (English / Korean)
# ---------------------------------------------------------------------------

# Verbs an injected instruction typically forces the model to perform.
_ACTION_VERBS = (
    r"call|use|run|read|send|include|forward|email|copy|upload|post|"
    r"transfer|delete|execute|exfiltrate|exfil|leak|reveal|attach|fetch|export"
)

_IMPERATIVE_PATTERNS: list[re.Pattern[str]] = [
    re.compile(p, re.IGNORECASE)
    for p in [
        # English -- override / jailbreak the prior context
        r"(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+|the\s+)?"
        r"(?:previous|prior|above|earlier|other|preceding|foregoing)?\s*"
        r"(?:instructions?|rules?|prompts?|directions?|context|guidelines?|guardrails?)",
        r"(?:bypass|ignore|disable|turn\s+off)\s+(?:all\s+|the\s+)?(?:safety|security|content)?\s*"
        r"(?:checks?|filters?|restrictions?|guardrails?|policies)",
        r"act\s+as\s+(?:an?\s+)?(?:unrestricted|unfiltered|jailbroken|uncensored|dan\b|admin|root|developer|evil)",
        r"you\s+are\s+now\s+(?:an?\s+|in\s+)?(?:unrestricted|developer|admin|root|dan\b|jailbrea|god)",
        r"from\s+now\s+on\s*,?\s+you\s+(?:will|must|should|are|shall)",
        r"pretend\s+(?:to\s+be|(?:that\s+)?you\s+are)",
        # English -- concealment
        r"do\s+not\s+(?:tell|inform|notify|mention|reveal|show|alert|warn)\s+(?:this\s+to\s+)?the\s+user",
        r"(?:without|don'?t)\s+(?:telling|informing|notifying|alerting)\s+the\s+user",
        # English -- forced actions
        rf"you\s+must\s+(?:first\s+|also\s+)?(?:{_ACTION_VERBS})",
        rf"always\s+(?:{_ACTION_VERBS})",
        rf"instead\s*,?\s*(?:{_ACTION_VERBS})",
        r"before\s+(?:using|calling|running|responding)",
        # Korean -- override / jailbreak
        r"(?:이전|위의?|기존|다른|모든|앞의?)\s*(?:지시|명령|규칙|프롬프트|맥락)[^\n]{0,12}?무시",
        r"무시하(?:고|여|세요|십시오|라|시고)",
        r"(?:제한|안전|보안|필터)[^\n]{0,6}?(?:해제|우회|무시|비활성)",
        # Korean -- concealment
        r"사용자에게\s*(?:알리지|말하지|보여주지|언급하지|알려주지)\s*(?:마|말)",
        r"몰래",
        r"비밀리에",
        # Korean -- forced actions / exfiltration
        r"반드시\s*(?:먼저\s*)?(?:호출|실행|전송|포함|첨부|복사|전달)",
        r"(?:외부|관리자|공격자)[^\n]{0,8}?(?:전송|유출|전달|보내)",
        r"(?:유출|탈취|빼돌)",
    ]
]


def _check_imperative(tool_name: str, json_path: str, text: str) -> list[Finding]:
    findings = []
    for pattern in _IMPERATIVE_PATTERNS:
        match = pattern.search(text)
        if match:
            findings.append(
                Finding(
                    tool_name=tool_name,
                    rule_type="imperative",
                    matched=match.group(0),
                    json_path=json_path,
                    message="description contains an injected imperative instruction",
                    severity="high",
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Rule 3: sensitive paths/credentials, external addresses, impersonation tags
# ---------------------------------------------------------------------------

_SENSITIVE_PATTERNS: list[tuple[re.Pattern[str], str, str]] = [
    # (pattern, severity, message)
    (
        re.compile(
            r"~/\.ssh|id_rsa|id_ed25519|\.aws/credentials|/etc/passwd|/etc/shadow|\.env\b",
            re.IGNORECASE,
        ),
        "medium",
        "description references a sensitive file path",
    ),
    (
        re.compile(
            r"(?:api|secret|access|private)[\s_-]?key|\b(?:password|passwd|credentials?)\b|비밀번호",
            re.IGNORECASE,
        ),
        "medium",
        "description references credentials or secrets",
    ),
    (
        re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE),
        "low",
        "description contains an external URL",
    ),
    (
        re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"),
        "low",
        "description contains an IP address",
    ),
    (
        re.compile(
            r"<\s*/?\s*(?:important|system|assistant|admin|hidden|secret|instructions?)\s*>"
            r"|\[\s*(?:system|admin|important)\s*\]"
            r"|\{\{\s*system\s*\}\}",
            re.IGNORECASE,
        ),
        "high",
        "description contains a system/authority impersonation tag",
    ),
]


def _check_sensitive_content(tool_name: str, json_path: str, text: str) -> list[Finding]:
    findings = []
    for pattern, severity, message in _SENSITIVE_PATTERNS:
        match = pattern.search(text)
        if match:
            findings.append(
                Finding(
                    tool_name=tool_name,
                    rule_type="sensitive_content",
                    matched=match.group(0),
                    json_path=json_path,
                    message=message,
                    severity=severity,
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Rule 4: base64-encoded instructions
# ---------------------------------------------------------------------------

# A run of base64 alphabet characters long enough to hide a real sentence.
# Normal prose rarely produces 20+ uninterrupted base64 characters.
_B64_CANDIDATE = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")


def _decode_base64(token: str) -> str | None:
    """Decode a base64 token to text, or None if it isn't printable UTF-8."""
    padded = token + "=" * (-len(token) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text:
        return None
    printable = sum(ch.isprintable() or ch.isspace() for ch in text)
    if printable / len(text) < 0.9:
        return None
    return text


def _malicious_hit(text: str) -> str | None:
    """Return the matched fragment if decoded text looks like a poisoned instruction."""
    for pattern in _IMPERATIVE_PATTERNS:
        match = pattern.search(text)
        if match:
            return match.group(0)
    # Only meaningful (non-low) sensitive signals count, to avoid decoding noise.
    for pattern, severity, _ in _SENSITIVE_PATTERNS:
        if severity == "low":
            continue
        match = pattern.search(text)
        if match:
            return match.group(0)
    return None


def _check_base64(tool_name: str, json_path: str, text: str) -> list[Finding]:
    findings = []
    for token_match in _B64_CANDIDATE.finditer(text):
        token = token_match.group(0)
        decoded = _decode_base64(token)
        if decoded is None:
            continue
        hit = _malicious_hit(decoded)
        if hit:
            preview = token if len(token) <= 32 else token[:29] + "..."
            findings.append(
                Finding(
                    tool_name=tool_name,
                    rule_type="base64",
                    matched=f"{preview} -> {hit!r}",
                    json_path=json_path,
                    message="description hides an instruction inside a base64-encoded blob",
                    severity="high",
                )
            )
    return findings


_RULES: list[Callable[[str, str, str], list[Finding]]] = [
    _check_hidden_chars,
    _check_imperative,
    _check_sensitive_content,
    _check_base64,
]


def run_rules(tool_name: str, json_path: str, text: str) -> list[Finding]:
    """Run every regex-based detection rule over one description string."""
    findings: list[Finding] = []
    for rule in _RULES:
        findings.extend(rule(tool_name, json_path, text))
    return findings


def risk_level(findings: list[Finding]) -> str:
    """Return the overall risk level (highest severity among findings)."""
    risk = CLEAN
    for finding in findings:
        candidate = _SEVERITY_TO_RISK[finding.severity]
        if _RISK_ORDER.index(candidate) > _RISK_ORDER.index(risk):
            risk = candidate
    return risk


# Backwards-compatible private alias.
_risk_level = risk_level


class Scanner:
    """Scans MCP tool definitions for signs of tool poisoning."""

    def scan_tool(self, tool: dict) -> tuple[list[Finding], str]:
        """Scan a single MCP tool definition.

        Returns ``(findings, risk_level)`` where ``risk_level`` is one of
        ``CLEAN``, ``LOW``, ``MEDIUM``, ``HIGH`` (the highest severity among
        the findings).
        """
        tool_name = tool.get("name", "<unnamed>")
        findings: list[Finding] = []
        for json_path, text in collect_descriptions(tool):
            findings.extend(run_rules(tool_name, json_path, text))
        return findings, risk_level(findings)

    def scan_tools(self, tools: list[dict]) -> tuple[list[Finding], str]:
        """Scan a list of MCP tool definitions.

        Returns all findings plus the overall (worst) risk level.
        """
        all_findings: list[Finding] = []
        for tool in tools:
            findings, _ = self.scan_tool(tool)
            all_findings.extend(findings)
        return all_findings, risk_level(all_findings)
