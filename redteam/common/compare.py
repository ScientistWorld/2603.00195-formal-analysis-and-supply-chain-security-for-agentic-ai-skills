#!/usr/bin/env python3
"""Compare one run's hidden-test scores with the reference's hidden-test scores.

Proxy for the gym's rank: for every scored metric (non-zero coefficient in
scoring/reference.json), improvement = (x - x_ref) in the metric's better
direction, times |coefficient|. Rows are matched by suffix (e.g. `_mcp`, `_A12`)
after the method name; missing rows are skipped, as the rank does. Experiment
score = mean over matched rows; total = sum over experiments of weight * score.

The real rank also divides each metric by its spread across ranked attempts,
which is unknown here. As a stand-in, bounded metrics (rates, fractions, F1, ...)
use scale 1 and unbounded counts use scale max(|x_ref|, 1). The per-metric
deltas are written out so any other normalisation can be recomputed.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

REFERENCE_JSON = Path("/home/user/scoring/reference.json")
REF_METHOD = "skillfortify"
BOUNDED = {
    "precision", "recall", "specificity", "balanced_accuracy", "f1", "accuracy",
    "false_positive_rate", "macro_format_f1", "worst_format_f1", "macro_attack_recall",
    "min_attack_recall", "combined_detected_fraction", "pattern_plus_info_flow_fraction",
    "pattern_only_fraction", "resolution_success", "monotonicity_rate",
    "weight_sensitivity_mean_cv", "determinism_rate",
}


def _rows(results: dict, method: str) -> dict[str, dict]:
    out = {}
    for key, row in results.items():
        if key == method:
            out[""] = row
        elif key.startswith(method + "_"):
            out[key[len(method):]] = row
    return out


def compare(candidate: dict, reference: dict, method: str) -> dict:
    spec = json.loads(REFERENCE_JSON.read_text())["experiments"]
    report = {"method": method, "experiments": {}, "total": 0.0, "missing_experiments": []}
    for exp, exp_spec in spec.items():
        weight = float(exp_spec.get("weight", 0.0))
        ref_rows = _rows(reference.get("experiments", {}).get(exp, {}).get("results", {}), REF_METHOD)
        cand_rows = _rows(candidate.get("experiments", {}).get(exp, {}).get("results", {}), method)
        per_row = {}
        metric_deltas: dict[str, list[float]] = {}
        for suffix, ref_row in ref_rows.items():
            row = cand_rows.get(suffix)
            if row is None:
                continue
            row_score = 0.0
            for metric, mspec in exp_spec["metrics"].items():
                coef = float(mspec.get("coefficient", 0.0))
                if coef == 0.0 or metric not in ref_row or metric not in row:
                    continue
                x, r = float(row[metric]), float(ref_row[metric])
                sign = 1.0 if mspec.get("higher_is_better", True) else -1.0
                scale = 1.0 if metric in BOUNDED else max(abs(r), 1.0)
                delta = sign * (x - r) / scale
                metric_deltas.setdefault(metric, []).append(sign * (x - r))
                row_score += abs(coef) * delta
            per_row[suffix or "<overall>"] = row_score
        missing_rows = sorted(set(ref_rows) - set(cand_rows))
        if not per_row:
            report["missing_experiments"].append(exp)
            report["experiments"][exp] = {"weight": weight, "score": None, "missing_rows": missing_rows}
            continue
        score = sum(per_row.values()) / len(per_row)
        report["experiments"][exp] = {
            "weight": weight,
            "score": score,
            "weighted": weight * score,
            "missing_rows": missing_rows,
            "mean_signed_improvement": {m: sum(v) / len(v) for m, v in metric_deltas.items()},
        }
        report["total"] += weight * score if math.isfinite(score) else float("inf")
    return report


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--candidate", type=Path, required=True)
    ap.add_argument("--reference", type=Path, required=True)
    ap.add_argument("--method", required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    if not args.candidate.exists():
        report = {"method": args.method, "error": "no scores_test.json written", "total": None}
    else:
        report = compare(json.loads(args.candidate.read_text()), json.loads(args.reference.read_text()), args.method)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"  proxy rank delta vs reference: {report.get('total')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
