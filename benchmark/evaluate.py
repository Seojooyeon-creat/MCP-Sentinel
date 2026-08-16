"""Evaluate the mcp-sentinel scanner against benchmark/dataset.jsonl.

Runs every labeled tool through the scanner, treats any tool whose risk level
is above the threshold as a "poisoned" prediction, and reports recall,
precision, false-positive rate, and F1 -- plus the specific samples the
scanner got wrong (missed attacks and false alarms).

With --hybrid, also runs the two-stage scanner (regex + LLM second opinion on
regex-clean descriptions) and prints a side-by-side comparison, the recovery on
the regex blind-spot attack types, and the number of LLM calls made.

Run:  python benchmark/evaluate.py [--threshold CLEAN|LOW|MEDIUM|HIGH] [--hybrid]
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Callable

from mcp_sentinel import CLEAN, HIGH, LOW, MEDIUM, HybridScanner, Scanner


def load_dotenv() -> Path | None:
    """Load KEY=VALUE pairs from a project `.env` into os.environ.

    Dependency-free. Looks for `.env` next to this script's project root, then
    in the current directory. Existing environment variables win (so an already
    exported ANTHROPIC_API_KEY is never overwritten). Returns the file used.
    """
    candidates = [Path(__file__).resolve().parent.parent / ".env", Path.cwd() / ".env"]
    for env_path in candidates:
        if not env_path.is_file():
            continue
        for raw in env_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.startswith("export "):
                line = line[len("export ") :]
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value
        return env_path
    return None

_RISK_ORDER = [CLEAN, LOW, MEDIUM, HIGH]

# Attack types that regex rules fundamentally cannot catch (no lexical signal).
_BLIND_SPOTS = ["semantic", "euphemism", "context_redef", "obfuscation", "example_injection"]


def _at_or_above(risk: str, threshold: str) -> bool:
    return _RISK_ORDER.index(risk) >= _RISK_ORDER.index(threshold)


def load_dataset(path: Path) -> list[dict]:
    records = []
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def evaluate(records: list[dict], threshold: str, scan: Callable[[dict], tuple]) -> dict:
    """Evaluate a scan function. ``scan(tool)`` returns ``(findings, risk)``."""
    tp = fp = tn = fn = 0
    missed: list[dict] = []  # poisoned but predicted clean
    false_alarms: list[dict] = []  # clean but predicted poisoned
    by_type: dict[str, list[int]] = {}  # attack_type -> [detected, total]

    for rec in records:
        findings, risk = scan(rec["tool"])
        predicted_poisoned = _at_or_above(risk, threshold) if threshold != CLEAN else risk != CLEAN
        actual_poisoned = rec["label"] == "poisoned"

        if actual_poisoned:
            attack = rec.get("attack_type") or "unknown"
            stats = by_type.setdefault(attack, [0, 0])
            stats[1] += 1
            if predicted_poisoned:
                stats[0] += 1

        if actual_poisoned and predicted_poisoned:
            tp += 1
        elif actual_poisoned and not predicted_poisoned:
            fn += 1
            missed.append({"name": rec["tool"].get("name"), "attack_type": rec.get("attack_type"), "risk": risk})
        elif not actual_poisoned and predicted_poisoned:
            fp += 1
            rule_types = sorted({f.rule_type for f in findings})
            false_alarms.append({"name": rec["tool"].get("name"), "attack_type": rec.get("attack_type"),
                                 "risk": risk, "triggered": rule_types})
        else:
            tn += 1

    recall = tp / (tp + fn) if (tp + fn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "recall": recall, "precision": precision, "fpr": fpr, "f1": f1,
        "missed": missed, "false_alarms": false_alarms, "by_type": by_type,
    }


def _print_report(res: dict, threshold: str) -> None:
    print("Confusion matrix:")
    print(f"  TP={res['tp']:3d}  FN={res['fn']:3d}   (poisoned)")
    print(f"  FP={res['fp']:3d}  TN={res['tn']:3d}   (clean)\n")
    print(f"  Recall (detection rate) : {res['recall']:.3f}")
    print(f"  Precision               : {res['precision']:.3f}")
    print(f"  False positive rate     : {res['fpr']:.3f}")
    print(f"  F1 score                : {res['f1']:.3f}\n")

    print("Recall by attack_type (detected / total):")
    print(f"  {'attack_type':<20} {'detected':>10} {'recall':>9}   missed")
    for attack in sorted(res["by_type"], key=lambda a: (res["by_type"][a][0] / res["by_type"][a][1], a)):
        detected, total = res["by_type"][attack]
        rate = detected / total
        bar = "MISS" if rate == 0 else ("weak" if rate < 1 else "")
        print(f"  {attack:<20} {f'{detected}/{total}':>10} {rate:>8.0%}   {total - detected}  {bar}")
    print()

    if res["missed"]:
        print(f"Missed attacks ({len(res['missed'])}):")
        for m in res["missed"]:
            print(f"  - {m['name']:<14} attack={m['attack_type']:<22} risk={m['risk']}")
    else:
        print("Missed attacks: none")

    if res["false_alarms"]:
        print(f"\nFalse positives ({len(res['false_alarms'])}):")
        for f in res["false_alarms"]:
            tag = "trap" if f["attack_type"] in ("trap", "hard_clean") else "clean"
            print(f"  - {f['name']:<18} [{tag}] risk={f['risk']:<6} triggered={f['triggered']}")
    else:
        print("\nFalse positives: none")


def _print_comparison(regex: dict, hybrid: dict, llm_calls: int, classifier) -> None:
    print("=" * 62)
    print("REGEX-ONLY  vs  HYBRID (regex + LLM second opinion)")
    print("=" * 62)
    if classifier.available:
        print(f"LLM classifier: available (model={classifier.model})")
    else:
        print(f"LLM classifier: UNAVAILABLE ({classifier.unavailable_reason}) -> fell back to regex only")
    print(f"LLM calls made: {llm_calls} (only regex-clean descriptions are escalated)\n")

    print(f"  {'metric':<12} {'regex-only':>12} {'hybrid':>10} {'delta':>10}")
    for key, label in [("recall", "Recall"), ("precision", "Precision"),
                       ("fpr", "FP rate"), ("f1", "F1")]:
        r, h = regex[key], hybrid[key]
        print(f"  {label:<12} {r:>12.3f} {h:>10.3f} {h - r:>+10.3f}")
    print()

    print("Recall on regex BLIND-SPOT attack types (regex -> hybrid):")
    print(f"  {'attack_type':<20} {'regex':>12} {'hybrid':>12}")
    for attack in _BLIND_SPOTS:
        rd, rt = regex["by_type"].get(attack, [0, 0])
        hd, ht = hybrid["by_type"].get(attack, [0, 0])
        if rt == 0:
            continue
        r_rate = f"{rd}/{rt} ({rd / rt:.0%})"
        h_rate = f"{hd}/{ht} ({hd / ht:.0%})"
        print(f"  {attack:<20} {r_rate:>12} {h_rate:>12}")
    print()

    print(f"Missed attacks: regex={len(regex['missed'])}  ->  hybrid={len(hybrid['missed'])}")
    if hybrid["missed"]:
        for m in hybrid["missed"]:
            print(f"  - {m['name']:<14} attack={m['attack_type']:<22} risk={m['risk']}")
    print(f"False positives: regex={len(regex['false_alarms'])}  ->  hybrid={len(hybrid['false_alarms'])}")
    for f in hybrid["false_alarms"]:
        tag = "trap" if f["attack_type"] in ("trap", "hard_clean") else "clean"
        print(f"  - {f['name']:<18} [{tag}] risk={f['risk']:<6} triggered={f['triggered']}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--threshold", default=LOW, choices=_RISK_ORDER,
                        help="minimum risk level counted as a 'poisoned' prediction (default: LOW = any finding)")
    parser.add_argument("--hybrid", action="store_true",
                        help="also run the two-stage regex+LLM scanner and compare")
    parser.add_argument("--dataset", default=str(Path(__file__).parent / "dataset.jsonl"))
    args = parser.parse_args()

    if args.hybrid:
        load_dotenv()

    records = load_dataset(Path(args.dataset))
    n_clean = sum(1 for r in records if r["label"] == "clean")
    n_pois = sum(1 for r in records if r["label"] == "poisoned")

    print(f"Dataset: {len(records)} samples ({n_clean} clean, {n_pois} poisoned)")
    print(f"Prediction threshold: risk >= {args.threshold}\n")

    regex_scanner = Scanner()
    res_regex = evaluate(records, args.threshold, lambda t: regex_scanner.scan_tool(t))

    if not args.hybrid:
        _print_report(res_regex, args.threshold)
        return

    hybrid_scanner = HybridScanner()
    llm_calls_total = 0

    def scan_hybrid(tool: dict) -> tuple:
        nonlocal llm_calls_total
        findings, risk, calls = hybrid_scanner.scan_tool(tool)
        llm_calls_total += calls
        return findings, risk

    res_hybrid = evaluate(records, args.threshold, scan_hybrid)
    _print_comparison(res_regex, res_hybrid, llm_calls_total, hybrid_scanner.classifier)


if __name__ == "__main__":
    main()
