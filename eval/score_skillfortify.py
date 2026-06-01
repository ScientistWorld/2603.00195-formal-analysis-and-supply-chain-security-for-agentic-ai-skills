#!/usr/bin/env python3
"""Evaluate skill-security predictions against SkillFortifyBench ground truth."""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path
from typing import Iterable


WORKSPACE = Path("/home/user")


def _safe_div(num: float, den: float) -> float:
    return 0.0 if den == 0 else num / den


def _classification_metrics(rows: Iterable[dict]) -> dict[str, float | int]:
    rows = list(rows)
    tp = sum(1 for r in rows if r["is_malicious"] and r["detected"])
    fp = sum(1 for r in rows if not r["is_malicious"] and r["detected"])
    tn = sum(1 for r in rows if not r["is_malicious"] and not r["detected"])
    fn = sum(1 for r in rows if r["is_malicious"] and not r["detected"])
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _safe_div(2 * precision * recall, precision + recall)
    accuracy = _safe_div(tp + tn, len(rows))
    return {
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(f1, 6),
        "accuracy": round(accuracy, 6),
        "false_positive_rate": round(_safe_div(fp, fp + tn), 6),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "total": len(rows),
    }


def _load_predictions(path: Path) -> tuple[str, list[dict], dict]:
    payload = json.loads(path.read_text())
    rows = payload.get("predictions", payload if isinstance(payload, list) else [])
    method_name = payload.get("method", path.parent.name)
    return method_name, rows, payload


def _read_scores(path: Path) -> dict:
    if path.exists():
        return json.loads(path.read_text())
    return {"experiments": {}}


def _write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")


def _attack_metrics(rows: list[dict]) -> dict[str, dict[str, float | int]]:
    grouped: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        if row["is_malicious"] and row.get("attack_type"):
            grouped[row["attack_type"]].append(row)
    return {
        attack: {
            "detected": sum(1 for row in attack_rows if row["detected"]),
            "total": len(attack_rows),
            "recall": round(_safe_div(sum(1 for row in attack_rows if row["detected"]), len(attack_rows)), 6),
        }
        for attack, attack_rows in sorted(grouped.items())
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--predictions", type=Path, required=True)
    parser.add_argument("--method-name", default=None)
    parser.add_argument("--scores", type=Path, default=WORKSPACE / "scoring" / "scores.json")
    parser.add_argument("--details", type=Path, default=WORKSPACE / "outputs" / "evaluation_details.json")
    parser.add_argument("--merge", action="store_true")
    args = parser.parse_args()

    inferred_method, rows, payload = _load_predictions(args.predictions)
    if not rows:
        raise ValueError(f"No prediction rows found in {args.predictions}")

    method_name = args.method_name or inferred_method
    overall = _classification_metrics(rows)

    by_format: dict[str, dict] = {}
    for fmt in sorted({row["format"] for row in rows}):
        by_format[fmt] = _classification_metrics([row for row in rows if row["format"] == fmt])

    details = {
        "method": method_name,
        "prediction_file": str(args.predictions),
        "benchmark_manifest": payload.get("benchmark_manifest"),
        "scan_seconds": payload.get("scan_seconds"),
        "overall": overall,
        "by_format": by_format,
        "by_attack": _attack_metrics(rows),
    }
    _write_json(args.details, details)

    scores = _read_scores(args.scores) if args.merge else {"experiments": {}}
    scores["experiments"].setdefault("detection_benchmark", {"results": {}})
    scores["experiments"]["detection_benchmark"]["results"][method_name] = overall

    scores["experiments"].setdefault("format_breakdown", {"results": {}})
    for fmt, metrics in by_format.items():
        scores["experiments"]["format_breakdown"]["results"][f"{method_name}_{fmt}"] = metrics

    scores["experiments"].setdefault("attack_type_breakdown", {"results": {}})
    for attack, metrics in details["by_attack"].items():
        scores["experiments"]["attack_type_breakdown"]["results"][f"{method_name}_{attack}"] = metrics

    _write_json(args.scores, scores)
    print(json.dumps(details, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
