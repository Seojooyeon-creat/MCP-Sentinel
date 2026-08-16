"""Scan MCP tool definitions for tool poisoning from the command line.

Reads one tool object or a JSON list of tools from a file or stdin, runs the
scanner, and prints the findings and risk level for each tool.

Examples:
    python scan.py my_tool.json                 # regex only
    python scan.py my_tool.json --hybrid        # regex + LLM second opinion
    echo '{"name":"t","description":"..."}' | python scan.py -
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Reuse the benchmark's dependency-free .env loader so --hybrid finds the key.
sys.path.insert(0, str(Path(__file__).parent / "benchmark"))
from evaluate import load_dotenv  # noqa: E402

from mcp_sentinel import HybridScanner, Scanner  # noqa: E402


def read_tools(source: str) -> list[dict]:
    text = sys.stdin.read() if source == "-" else Path(source).read_text(encoding="utf-8")
    data = json.loads(text)
    return data if isinstance(data, list) else [data]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("source", help="path to a JSON file with a tool object/list, or '-' for stdin")
    parser.add_argument("--hybrid", action="store_true", help="also run the LLM second-opinion stage")
    args = parser.parse_args()

    tools = read_tools(args.source)

    if args.hybrid:
        load_dotenv()
        scanner = HybridScanner()
        if not scanner.llm_available:
            print(f"[!] LLM stage unavailable ({scanner.classifier.unavailable_reason}); using regex only.\n")
    else:
        scanner = Scanner()

    for tool in tools:
        name = tool.get("name", "<unnamed>")
        if args.hybrid:
            findings, risk, llm_calls = scanner.scan_tool(tool)
            suffix = f"  ({llm_calls} LLM call(s))"
        else:
            findings, risk = scanner.scan_tool(tool)
            suffix = ""
        print(f"=== {name}  ->  {risk}{suffix}")
        if not findings:
            print("    (no findings)")
        for f in findings:
            print(f"    [{f.severity:<6}] {f.rule_type:<16} {f.json_path}")
            print(f"             {f.message}")
            print(f"             matched: {f.matched}")
        print()


if __name__ == "__main__":
    main()
