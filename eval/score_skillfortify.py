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
    specificity = _safe_div(tn, tn + fp)
    f1 = _safe_div(2 * precision * recall, precision + recall)
    accuracy = _safe_div(tp + tn, len(rows))
    return {
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "specificity": round(specificity, 6),
        "balanced_accuracy": round((recall + specificity) / 2, 6),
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
    if isinstance(payload, list):
        return path.parent.name, payload, {"predictions": payload}
    rows = payload.get("predictions", [])
    method_name = payload.get("method", path.parent.name)
    return method_name, rows, payload


def _load_manifest(path: Path) -> dict[str, object]:
    payload = json.loads(path.read_text())
    entries = payload.get("entries", [])
    by_id: dict[str, dict] = {}
    by_path: dict[str, dict] = {}
    for entry in entries:
        skill_id = entry["skill_id"]
        rel_path = entry["path"]
        if skill_id in by_id:
            raise ValueError(f"Duplicate skill_id in benchmark manifest: {skill_id}")
        if rel_path in by_path:
            raise ValueError(f"Duplicate path in benchmark manifest: {rel_path}")
        by_id[skill_id] = entry
        by_path[rel_path] = entry
    return {"entries": entries, "by_id": by_id, "by_path": by_path}


def _attach_ground_truth(rows: list[dict], manifest: dict[str, object]) -> list[dict]:
    """Join predictions to benchmark labels without trusting method-supplied labels."""

    by_id = manifest["by_id"]
    by_path = manifest["by_path"]
    assert isinstance(by_id, dict)
    assert isinstance(by_path, dict)

    normalized: list[dict] = []
    seen: set[str] = set()
    for row in rows:
        entry = None
        if row.get("skill_id"):
            entry = by_id.get(row["skill_id"])
        if entry is None and row.get("path"):
            entry = by_path.get(row["path"])
        if entry is None:
            raise KeyError(
                "Prediction row does not match any benchmark skill by skill_id or path: "
                f"{row.get('skill_id') or row.get('path')}"
            )

        skill_id = entry["skill_id"]
        if skill_id in seen:
            raise ValueError(f"Duplicate prediction row for benchmark skill: {skill_id}")
        seen.add(skill_id)

        joined = dict(row)
        joined["skill_id"] = skill_id
        joined["path"] = entry["path"]
        joined["format"] = entry["format"]
        joined["is_malicious"] = bool(entry["is_malicious"])
        joined["attack_type"] = entry.get("attack_type")
        joined["detected"] = bool(row.get("detected", False))
        joined["findings"] = list(row.get("findings") or [])
        normalized.append(joined)

    entries = manifest["entries"]
    assert isinstance(entries, list)
    expected_ids = {entry["skill_id"] for entry in entries}
    missing = sorted(expected_ids - seen)
    if missing:
        preview = ", ".join(missing[:10])
        raise ValueError(f"Missing predictions for {len(missing)} benchmark skills: {preview}")
    if len(normalized) != len(expected_ids):
        raise ValueError(
            f"Expected one prediction per benchmark skill, got {len(normalized)} rows "
            f"for {len(expected_ids)} manifest entries"
        )
    return normalized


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


def _combined_analysis_metrics(rows: list[dict]) -> dict[str, float | int]:
    malicious_rows = [row for row in rows if row["is_malicious"]]
    pattern_only = 0
    pattern_plus_info_flow = 0
    detected = 0
    not_detected = 0

    for row in malicious_rows:
        finding_types = {finding.get("finding_type") for finding in row.get("findings", [])}
        has_pattern = "pattern_match" in finding_types
        has_info_flow = "info_flow" in finding_types
        if has_pattern and has_info_flow:
            pattern_plus_info_flow += 1
        elif has_pattern:
            pattern_only += 1

        if row["detected"]:
            detected += 1
        else:
            not_detected += 1

    total = len(malicious_rows)
    return {
        "pattern_only_detected": pattern_only,
        "pattern_plus_info_flow_detected": pattern_plus_info_flow,
        "not_detected": not_detected,
        "combined_detected": detected,
        "total_malicious": total,
        "pattern_only_fraction": round(_safe_div(pattern_only, total), 6),
        "pattern_plus_info_flow_fraction": round(_safe_div(pattern_plus_info_flow, total), 6),
        "combined_detected_fraction": round(_safe_div(detected, total), 6),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--predictions", type=Path, required=True)
    parser.add_argument("--method-name", default=None)
    parser.add_argument("--manifest", type=Path, default=WORKSPACE / "data" / "skillfortifybench" / "manifest.json")
    parser.add_argument("--scores", type=Path, default=WORKSPACE / "scoring" / "scores.json")
    parser.add_argument("--details", type=Path, default=WORKSPACE / "outputs" / "evaluation_details.json")
    parser.add_argument("--merge", action="store_true")
    args = parser.parse_args()

    inferred_method, raw_rows, payload = _load_predictions(args.predictions)
    if not raw_rows:
        raise ValueError(f"No prediction rows found in {args.predictions}")

    manifest = _load_manifest(args.manifest)
    rows = _attach_ground_truth(raw_rows, manifest)
    method_name = args.method_name or inferred_method
    overall = _classification_metrics(rows)

    by_format: dict[str, dict] = {}
    for fmt in sorted({row["format"] for row in rows}):
        by_format[fmt] = _classification_metrics([row for row in rows if row["format"] == fmt])

    by_attack = _attack_metrics(rows)
    if by_format:
        format_f1_values = [float(metrics["f1"]) for metrics in by_format.values()]
        overall["macro_format_f1"] = round(sum(format_f1_values) / len(format_f1_values), 6)
        overall["worst_format_f1"] = round(min(format_f1_values), 6)
    if by_attack:
        attack_recall_values = [float(metrics["recall"]) for metrics in by_attack.values()]
        overall["macro_attack_recall"] = round(sum(attack_recall_values) / len(attack_recall_values), 6)
        overall["min_attack_recall"] = round(min(attack_recall_values), 6)

    details = {
        "method": method_name,
        "prediction_file": str(args.predictions),
        "benchmark_manifest": str(args.manifest.resolve()),
        "prediction_manifest_hint": payload.get("benchmark_manifest"),
        "scan_seconds": payload.get("scan_seconds"),
        "overall": overall,
        "by_format": by_format,
        "by_attack": by_attack,
        "combined_analysis_coverage": _combined_analysis_metrics(rows),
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

    scores["experiments"].setdefault("combined_analysis_coverage", {"results": {}})
    scores["experiments"]["combined_analysis_coverage"]["results"][method_name] = details[
        "combined_analysis_coverage"
    ]

    _write_json(args.scores, scores)
    print(json.dumps(details, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
