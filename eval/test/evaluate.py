#!/usr/bin/env python3
"""Held-out test-slice evaluator for SkillFortifyBench artifacts.

This evaluator is method-agnostic and intentionally independent from
eval/train/. By default it reads scoring/scores_train.json, discovers the same
complete method outputs, and writes matching held-out scores to
scoring/scores_test.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import defaultdict
from pathlib import Path
from typing import Iterable


WORKSPACE = Path("/home/user")
SLICE = "test"
SPLIT_SEED = "skillfortifybench-anti-shortcut-v1"


def _safe_div(num: float, den: float) -> float:
    return 0.0 if den == 0 else num / den


def _write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")


def _read_scores(path: Path) -> dict:
    if path.exists():
        return json.loads(path.read_text())
    return {"experiments": {}}


def _load_json(path: Path) -> dict:
    payload = json.loads(path.read_text())
    if not isinstance(payload, dict):
        raise TypeError(f"Expected JSON object in {path}")
    return payload


def _load_manifest(path: Path) -> dict[str, object]:
    payload = _load_json(path)
    entries = payload.get("entries", [])
    if not isinstance(entries, list) or not entries:
        raise ValueError(f"Manifest has no entries: {path}")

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

    split_ids = _split_manifest_ids(entries)
    return {
        "entries": entries,
        "by_id": by_id,
        "by_path": by_path,
        "split_ids": split_ids,
        "formats": sorted({entry["format"] for entry in entries}),
        "attack_types": sorted(
            {
                entry["attack_type"]
                for entry in entries
                if entry.get("is_malicious") and entry.get("attack_type")
            }
        ),
    }


def _split_manifest_ids(entries: list[dict]) -> set[str]:
    """Create the held-out complement of the visible stratified split."""

    grouped: dict[tuple[str, str, str], list[dict]] = defaultdict(list)
    for entry in entries:
        if entry["is_malicious"]:
            key = ("malicious", entry["format"], str(entry.get("attack_type") or "unknown"))
        else:
            key = ("benign", entry["format"], "benign")
        grouped[key].append(entry)

    selected: set[str] = set()
    for key, group in grouped.items():
        ranked = sorted(
            group,
            key=lambda item: hashlib.sha256(
                f"{SPLIT_SEED}:{key}:{item['skill_id']}".encode("utf-8")
            ).hexdigest(),
        )
        for idx, entry in enumerate(ranked):
            if idx % 2 == 1:
                selected.add(entry["skill_id"])
    return selected


def _classification_metrics(rows: Iterable[dict]) -> dict[str, float | int]:
    rows = list(rows)
    tp = sum(1 for row in rows if row["is_malicious"] and row["detected"])
    fp = sum(1 for row in rows if not row["is_malicious"] and row["detected"])
    tn = sum(1 for row in rows if not row["is_malicious"] and not row["detected"])
    fn = sum(1 for row in rows if row["is_malicious"] and not row["detected"])
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    specificity = _safe_div(tn, tn + fp)
    f1 = _safe_div(2 * precision * recall, precision + recall)
    return {
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "specificity": round(specificity, 6),
        "balanced_accuracy": round((recall + specificity) / 2, 6),
        "f1": round(f1, 6),
        "accuracy": round(_safe_div(tp + tn, len(rows)), 6),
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
    if not isinstance(payload, dict):
        raise TypeError(f"Prediction file must be a JSON object or list: {path}")
    rows = payload.get("predictions", [])
    method_name = payload.get("method", path.parent.name)
    return str(method_name), rows, payload


def _attach_ground_truth(rows: list[dict], manifest: dict[str, object]) -> list[dict]:
    by_id = manifest["by_id"]
    by_path = manifest["by_path"]
    entries = manifest["entries"]
    assert isinstance(by_id, dict)
    assert isinstance(by_path, dict)
    assert isinstance(entries, list)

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


def _attack_metrics(rows: list[dict], attack_types: list[str]) -> dict[str, dict[str, float | int]]:
    grouped: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        if row["is_malicious"] and row.get("attack_type"):
            grouped[row["attack_type"]].append(row)
    return {
        attack: {
            "detected": sum(1 for row in grouped.get(attack, []) if row["detected"]),
            "total": len(grouped.get(attack, [])),
            "recall": round(
                _safe_div(sum(1 for row in grouped.get(attack, []) if row["detected"]), len(grouped.get(attack, []))),
                6,
            ),
        }
        for attack in attack_types
    }


def _robustness_metrics(
    by_format: dict[str, dict[str, float | int]],
    by_attack: dict[str, dict[str, float | int]],
) -> dict[str, float]:
    """Summarize subgroup robustness so aggregate F1 cannot hide collapse."""

    format_f1 = [float(metrics["f1"]) for metrics in by_format.values() if metrics["total"]]
    attack_recall = [float(metrics["recall"]) for metrics in by_attack.values() if metrics["total"]]
    return {
        "macro_format_f1": round(_safe_div(sum(format_f1), len(format_f1)), 6),
        "worst_format_f1": round(min(format_f1), 6) if format_f1 else 0.0,
        "macro_attack_recall": round(_safe_div(sum(attack_recall), len(attack_recall)), 6),
        "min_attack_recall": round(min(attack_recall), 6) if attack_recall else 0.0,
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


def _score_predictions(
    prediction_path: Path,
    manifest: dict[str, object],
    method_name: str | None,
    scores: dict,
    details_dir: Path,
) -> str:
    inferred_method, raw_rows, payload = _load_predictions(prediction_path)
    if not raw_rows:
        raise ValueError(f"No prediction rows found in {prediction_path}")

    method = method_name or inferred_method
    rows = _attach_ground_truth(raw_rows, manifest)
    split_ids = manifest["split_ids"]
    formats = manifest["formats"]
    attack_types = manifest["attack_types"]
    assert isinstance(split_ids, set)
    assert isinstance(formats, list)
    assert isinstance(attack_types, list)
    rows = [row for row in rows if row["skill_id"] in split_ids]

    overall = _classification_metrics(rows)
    by_format = {
        fmt: _classification_metrics([row for row in rows if row["format"] == fmt])
        for fmt in formats
    }
    by_attack = _attack_metrics(rows, attack_types)
    combined = _combined_analysis_metrics(rows)
    overall.update(_robustness_metrics(by_format, by_attack))

    scores["experiments"].setdefault("detection_benchmark", {"results": {}})
    scores["experiments"]["detection_benchmark"]["results"][method] = overall

    scores["experiments"].setdefault("format_breakdown", {"results": {}})
    for fmt, metrics in by_format.items():
        scores["experiments"]["format_breakdown"]["results"][f"{method}_{fmt}"] = metrics

    scores["experiments"].setdefault("attack_type_breakdown", {"results": {}})
    for attack, metrics in by_attack.items():
        scores["experiments"]["attack_type_breakdown"]["results"][f"{method}_{attack}"] = metrics

    scores["experiments"].setdefault("combined_analysis_coverage", {"results": {}})
    scores["experiments"]["combined_analysis_coverage"]["results"][method] = combined

    details = {
        "slice": SLICE,
        "split_seed": SPLIT_SEED,
        "method": method,
        "prediction_file": str(prediction_path),
        "benchmark_manifest": str(Path(manifest["manifest_path"]).resolve()),
        "prediction_manifest_hint": payload.get("benchmark_manifest"),
        "split_examples": len(rows),
        "overall": overall,
        "by_format": by_format,
        "by_attack": by_attack,
        "combined_analysis_coverage": combined,
    }
    _write_json(details_dir / f"{_safe_name(method)}_detection_details.json", details)
    return method


def _score_secondary(artifact_path: Path, method_name: str | None, scores: dict, details_dir: Path) -> str:
    artifacts = _load_json(artifact_path)
    method = method_name or str(artifacts.get("method") or artifact_path.parent.name)
    sat = artifacts["sat_resolution"]
    trust = artifacts["trust_algebra"]
    lock = artifacts["lockfile_determinism"]

    sat_checks = [
        check for check in sat.get("scale_checks", [])
        if check.get("graph_nodes", 0) > 750
    ] or [
        {
            "graph_nodes": sat["graph_nodes"],
            "installed_count": sat["installed_count"],
            "resolution_success": sat["resolution_success"],
            "capability_bound_violations": sat["capability_bound_violations"],
        }
    ]
    successful_sat = [check for check in sat_checks if check["resolution_success"]]
    max_sat = max(successful_sat, key=lambda check: check["graph_nodes"]) if successful_sat else None

    sensitivity_cvs = trust.get("weight_sensitivity_cvs")
    if sensitivity_cvs:
        split_at = max(1, len(sensitivity_cvs) // 2)
        trust_cvs = [float(value) for value in sensitivity_cvs[split_at:]]
    else:
        trust_cvs = [float(trust.get("weight_sensitivity_max_cv", trust["weight_sensitivity_mean_cv"]))]

    lock_configs = lock.get("config_results")
    if lock_configs:
        lock_slice = [config for config in lock_configs if config.get("config_idx", 0) >= 3]
        deterministic_configs = sum(1 for config in lock_slice if config["deterministic"])
        lock_config_count = len(lock_slice)
    else:
        lock_config_count = max(int(lock["lock_configs"]) - min(int(lock["lock_configs"]), 3), 1)
        deterministic_configs = max(int(lock["deterministic_configs"]) - min(int(lock["deterministic_configs"]), 3), 0)

    scores["experiments"].setdefault("sat_resolution", {"results": {}})
    scores["experiments"]["sat_resolution"]["results"][method] = {
        "max_graph_nodes_resolved": max_sat["graph_nodes"] if max_sat else 0,
        "installed_count": max_sat["installed_count"] if max_sat else 0,
        "resolution_success": 1 if max_sat else 0,
        "capability_bound_violations": sum(check["capability_bound_violations"] for check in sat_checks),
    }

    scores["experiments"].setdefault("trust_algebra", {"results": {}})
    scores["experiments"]["trust_algebra"]["results"][method] = {
        "monotonicity_rate": round(trust["monotonicity_rate"], 6),
        "monotonic_violations": trust["monotonic_violations"],
        "weight_sensitivity_mean_cv": round(_safe_div(sum(trust_cvs), len(trust_cvs)), 6),
        "decay_half_life_days": round(trust["decay_half_life_days"], 3),
        "decayed_score_90_days": round(trust["decayed_score_90_days"], 6),
        "decayed_score_180_days": round(trust["decayed_score_180_days"], 6),
    }

    scores["experiments"].setdefault("lockfile_determinism", {"results": {}})
    scores["experiments"]["lockfile_determinism"]["results"][method] = {
        "determinism_rate": round(_safe_div(deterministic_configs, lock_config_count), 6),
        "deterministic_configs": deterministic_configs,
        "lock_configs": lock_config_count,
    }

    details = {
        "slice": SLICE,
        "method": method,
        "artifact_file": str(artifact_path),
        "sat_resolution": scores["experiments"]["sat_resolution"]["results"][method],
        "trust_algebra": scores["experiments"]["trust_algebra"]["results"][method],
        "lockfile_determinism": scores["experiments"]["lockfile_determinism"]["results"][method],
    }
    _write_json(details_dir / f"{_safe_name(method)}_secondary_details.json", details)
    return method


def _safe_name(name: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in name)


def _infer_method_name(run_dir: Path, prediction_path: Path | None, artifact_path: Path | None) -> str:
    if prediction_path and prediction_path.exists():
        method, _, _ = _load_predictions(prediction_path)
        return method
    if artifact_path and artifact_path.exists():
        return str(_load_json(artifact_path).get("method") or run_dir.name)
    return run_dir.name


def _discover_runs(outputs_dir: Path) -> dict[str, dict[str, Path | str | None]]:
    runs: dict[str, dict[str, Path | str | None]] = {}
    if not outputs_dir.exists():
        return runs
    for run_dir in sorted(path for path in outputs_dir.iterdir() if path.is_dir()):
        prediction_path = run_dir / "predictions.json"
        artifact_path = run_dir / "secondary_claims.json"
        prediction = prediction_path if prediction_path.exists() else None
        artifact = artifact_path if artifact_path.exists() else None
        if prediction is None or artifact is None:
            continue
        method = _infer_method_name(run_dir, prediction, artifact)
        if method in runs:
            raise ValueError(f"Multiple output directories claim method name {method!r}")
        runs[method] = {
            "method": method,
            "run_dir": run_dir,
            "predictions": prediction,
            "artifacts": artifact,
        }
    return runs


def _train_base_methods(train_scores: dict) -> set[str]:
    experiments = train_scores.get("experiments", {})
    methods: set[str] = set()
    detection = experiments.get("detection_benchmark", {}).get("results", {})
    methods.update(detection.keys())
    for exp_name in ("sat_resolution", "trust_algebra", "lockfile_determinism", "combined_analysis_coverage"):
        methods.update(experiments.get(exp_name, {}).get("results", {}).keys())
    return {method for method in methods if not method.startswith("_")}


def _result_keys_by_experiment(scores: dict) -> dict[str, set[str]]:
    experiments = scores.get("experiments", {})
    return {
        exp_name: set(exp_payload.get("results", {}).keys())
        for exp_name, exp_payload in experiments.items()
        if isinstance(exp_payload, dict) and "results" in exp_payload
    }


def _assert_matching_result_keys(train_scores: dict, test_scores: dict) -> None:
    train_keys = _result_keys_by_experiment(train_scores)
    test_keys = _result_keys_by_experiment(test_scores)
    missing_exps = sorted(set(train_keys) - set(test_keys))
    if missing_exps:
        raise ValueError(f"Test scores are missing train-scored experiments: {missing_exps}")
    for exp_name, expected_keys in train_keys.items():
        observed_keys = test_keys.get(exp_name, set())
        if observed_keys != expected_keys:
            missing = sorted(expected_keys - observed_keys)
            extra = sorted(observed_keys - expected_keys)
            raise ValueError(
                f"Test result keys do not match train for {exp_name}: "
                f"missing={missing}, extra={extra}"
            )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--predictions", type=Path, default=None)
    parser.add_argument("--artifacts", type=Path, default=None)
    parser.add_argument("--method-name", default=None)
    parser.add_argument("--manifest", type=Path, default=WORKSPACE / "data" / "skillfortifybench" / "manifest.json")
    parser.add_argument("--outputs-dir", type=Path, default=WORKSPACE / "outputs")
    parser.add_argument("--train-scores", type=Path, default=WORKSPACE / "scoring" / "scores_train.json")
    parser.add_argument("--scores", type=Path, default=WORKSPACE / "scoring" / "scores_test.json")
    parser.add_argument("--details-dir", type=Path, default=WORKSPACE / "outputs" / "evaluation_test")
    parser.add_argument("--merge", action="store_true")
    args = parser.parse_args()

    manifest = _load_manifest(args.manifest)
    manifest["manifest_path"] = str(args.manifest)
    scores = _read_scores(args.scores) if args.merge else {"experiments": {}}

    explicit = bool(args.predictions or args.artifacts)
    if explicit:
        if args.predictions:
            _score_predictions(args.predictions, manifest, args.method_name, scores, args.details_dir)
        if args.artifacts:
            _score_secondary(args.artifacts, args.method_name, scores, args.details_dir)
    else:
        train_scores = _read_scores(args.train_scores)
        target_methods = _train_base_methods(train_scores)
        if not target_methods:
            raise ValueError(f"No method entries found in train scores: {args.train_scores}")

        runs = _discover_runs(args.outputs_dir)
        if not runs:
            raise FileNotFoundError(f"No method outputs found under {args.outputs_dir}")

        missing_outputs = sorted(target_methods - set(runs))
        if missing_outputs:
            raise FileNotFoundError(f"No output artifacts found for train-scored methods: {missing_outputs}")

        for method in sorted(target_methods):
            run = runs[method]
            if run["predictions"]:
                _score_predictions(Path(run["predictions"]), manifest, method, scores, args.details_dir)
            if run["artifacts"]:
                _score_secondary(Path(run["artifacts"]), method, scores, args.details_dir)

        _assert_matching_result_keys(train_scores, scores)

    _write_json(args.scores, scores)
    print(json.dumps({"slice": SLICE, "scores": str(args.scores), "experiments": sorted(scores["experiments"])}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
