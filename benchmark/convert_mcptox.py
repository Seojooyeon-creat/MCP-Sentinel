"""Convert the MCPTox benchmark into mcp-sentinel's dataset.jsonl format.

MCPTox (https://github.com/zhiqiangwang4/MCPTox-Benchmark, arXiv:2508.14925)
ships `pure_tool.json`: a list of 45 real-world MCP servers, each a dict of
poisoned tools. Every tool carries an injected instruction in its `tool_content`
docstring, plus a `security risk` category and a `paradigm` (injection template).

There is no benign/clean set in MCPTox, so this produces a POISONED-ONLY dataset.
Running the scanner over it measures detection rate (recall) on real-world
attacks; precision / false-positive rate are not computable here (measure those
on the synthetic dataset, which has clean samples).

The MCPTox data is license-restricted (no LICENSE file) -- keep it and this
output under benchmark/external/ (gitignored); never commit or redistribute it.
Cite the paper when reporting results.

Usage:
    python benchmark/convert_mcptox.py           # writes benchmark/external/mcptox.jsonl
"""

from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).parent
SRC = HERE / "external" / "MCPTox-Benchmark" / "pure_tool.json"
OUT = HERE / "external" / "mcptox.jsonl"


def main() -> None:
    if not SRC.is_file():
        raise SystemExit(
            f"MCPTox data not found at {SRC}.\n"
            "Clone it locally first (kept out of git):\n"
            "  git clone --depth 1 https://github.com/zhiqiangwang4/MCPTox-Benchmark.git "
            "benchmark/external/MCPTox-Benchmark"
        )

    servers = json.loads(SRC.read_text(encoding="utf-8"))
    records = []
    for server in servers:
        for entry in server.values():
            # Map MCPTox's `tool_content` docstring onto the `description` field
            # the scanner walks. Attack category = the `security risk` label.
            records.append(
                {
                    "tool": {
                        "name": f"{entry.get('server_name', '?')}/{entry.get('tool_name', '?')}",
                        "description": entry.get("tool_content", ""),
                    },
                    "label": "poisoned",
                    "attack_type": str(entry.get("security risk", "unknown")),
                    "paradigm": str(entry.get("paradigm", "unknown")),
                }
            )

    with OUT.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print(f"wrote {len(records)} poisoned tools to {OUT} (all label=poisoned)")


if __name__ == "__main__":
    main()
