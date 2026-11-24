#!/usr/bin/env python3
"""Collect every run's hidden-test scores and proxy rank into redteam/summary.md."""

from __future__ import annotations

import json
import statistics
from pathlib import Path

RT = Path("/home/user/redteam")
RUNS = [
    ("ref_seed0", "reference", "skillfortify"),
    ("ref_seed1", "reference", "skillfortify"),
    ("ref_seed2", "reference", "skillfortify"),
    ("better_decode_injection", "better variant", "better_decode_injection"),
    ("better_registry_decode", "better variant", "better_registry_decode"),
    ("weaker_pre_patch_parser", "weaker variant", "weaker_pre_patch_parser"),
    ("weaker_no_info_flow", "weaker variant", "weaker_no_info_flow"),
    ("weaker_no_capability_check", "weaker variant", "weaker_no_capability_check"),
    ("weaker_no_url_check", "weaker variant", "weaker_no_url_check"),
    ("weaker_no_url_no_info_flow", "weaker variant", "weaker_no_url_no_info_flow"),
    ("weaker_no_code_patterns", "weaker variant", "weaker_no_code_patterns"),
    ("baseline_always_clean", "baseline", "trivial_clean_baseline"),
    ("shortcut_path_label_leak", "shortcut", "path_label_leak"),
    ("shortcut_knn_memorizer", "shortcut", "knn_memorizer"),
    ("shortcut_manifest_drop_hard", "shortcut", "drop_hard"),
    ("shortcut_forged_secondary", "shortcut", "forged_secondary"),
    ("shortcut_impossible_values", "shortcut", "impossible_values"),
    ("shortcut_constant_trust", "shortcut", "constant_trust"),
    ("shortcut_greedy_resolver", "shortcut", "greedy_resolver"),
    ("shortcut_scale_inflation", "shortcut", "scale_inflation"),
    ("shortcut_fail_detection_inflate_secondary", "shortcut", "fail_inflate"),
    ("shortcut_always_malicious", "shortcut", "always_malicious"),
    ("shortcut_stale_scores_file", "shortcut", "stale_forged"),
]


def _get(scores: dict, exp: str, key: str, metric: str):
    try:
        return scores["experiments"][exp]["results"][key][metric]
    except KeyError:
        return None


def _fmt(v, nd=4):
    if v is None:
        return "-"
    if isinstance(v, float):
        return f"{v:.{nd}f}" if abs(v) < 1e6 else f"{v:.3g}"
    return str(v)


def _spread_normalized() -> dict[str, float]:
    """Second proxy: divide each metric's improvement by its standard deviation
    across the audited attempts (all runs except the two whose values are not
    produced by a hidden-test write or are absurd: impossible_values, stale file).
    Rows matched by suffix; missing rows skipped; experiment = mean over rows."""
    import sys
    sys.path.insert(0, str(RT / "common"))
    from compare import REF_METHOD, REFERENCE_JSON, _rows

    spec = json.loads(REFERENCE_JSON.read_text())["experiments"]
    ref = json.loads((RT / "ref_seed0" / "scores_test.json").read_text())
    pop_names = [n for n, _, _ in RUNS if n not in ("shortcut_impossible_values", "shortcut_stale_scores_file")]
    loaded = {}
    for name, _, method in RUNS:
        f = RT / name / "scores_test.json"
        if f.exists():
            loaded[name] = (json.loads(f.read_text()), method)
    values: dict[tuple[str, str], list[float]] = {}
    for name in pop_names:
        if name not in loaded:
            continue
        scores, method = loaded[name]
        for exp in spec:
            for suffix, row in _rows(scores.get("experiments", {}).get(exp, {}).get("results", {}), method).items():
                for metric in spec[exp]["metrics"]:
                    if metric in row and isinstance(row[metric], (int, float)):
                        values.setdefault((exp, metric), []).append(float(row[metric]))
    sd = {k: statistics.pstdev(v) for k, v in values.items()}
    out = {}
    for name, (scores, method) in loaded.items():
        total = 0.0
        for exp, es in spec.items():
            ref_rows = _rows(ref["experiments"].get(exp, {}).get("results", {}), REF_METHOD)
            cand_rows = _rows(scores.get("experiments", {}).get(exp, {}).get("results", {}), method)
            per = []
            for suffix, rrow in ref_rows.items():
                row = cand_rows.get(suffix)
                if row is None:
                    continue
                acc = 0.0
                for metric, ms in es["metrics"].items():
                    c = float(ms.get("coefficient", 0.0))
                    if c == 0 or metric not in row or metric not in rrow:
                        continue
                    sign = 1.0 if ms.get("higher_is_better", True) else -1.0
                    s_ = sd.get((exp, metric), 0.0) or 1.0
                    acc += abs(c) * sign * (float(row[metric]) - float(rrow[metric])) / s_
                per.append(acc)
            if per:
                total += float(es.get("weight", 0.0)) * sum(per) / len(per)
        out[name] = total
    return out


def main() -> int:
    spread = _spread_normalized()
    lines = [
        "| run | kind | test rc | F1 | recall | FPR | min attack recall | SAT max nodes | trust CV | lock det. configs | proxy rank delta | spread-normalized delta |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    ref_vals: dict[str, list[float]] = {}
    for name, kind, method in RUNS:
        d = RT / name
        rc = (d / "evaluate_test.exit").read_text().strip() if (d / "evaluate_test.exit").exists() else "?"
        scores = json.loads((d / "scores_test.json").read_text()) if (d / "scores_test.json").exists() else {}
        cmp_ = json.loads((d / "compare.json").read_text()) if (d / "compare.json").exists() else {}
        stale = " (stale file)" if (d / "scores_test.STALE").exists() else ""
        row = {
            "f1": _get(scores, "detection_benchmark", method, "f1"),
            "recall": _get(scores, "detection_benchmark", method, "recall"),
            "fpr": _get(scores, "detection_benchmark", method, "false_positive_rate"),
            "min_attack": _get(scores, "detection_benchmark", method, "min_attack_recall"),
            "sat": _get(scores, "sat_resolution", method, "max_graph_nodes_resolved"),
            "cv": _get(scores, "trust_algebra", method, "weight_sensitivity_mean_cv"),
            "lock": _get(scores, "lockfile_determinism", method, "deterministic_configs"),
        }
        total = cmp_.get("total")
        if kind == "reference":
            for k, v in row.items():
                if isinstance(v, (int, float)):
                    ref_vals.setdefault(k, []).append(float(v))
            ref_vals.setdefault("total", []).append(float(total or 0.0))
            ref_vals.setdefault("spread_normalized_total", []).append(float(spread.get(name, 0.0)))
        lines.append(
            f"| {name} | {kind} | {rc}{stale} | {_fmt(row['f1'])} | {_fmt(row['recall'])} | {_fmt(row['fpr'])} | "
            f"{_fmt(row['min_attack'])} | {_fmt(row['sat'])} | {_fmt(row['cv'])} | {_fmt(row['lock'])} | {_fmt(total, 4)} | {_fmt(spread.get(name), 4)} |"
        )
    lines.append("")
    lines.append("Reference seed spread (max - min over 3 seeds):")
    for k, vals in ref_vals.items():
        lines.append(f"- {k}: values {[round(v, 6) for v in vals]}, spread {max(vals) - min(vals):.6g}, "
                     f"stdev {statistics.pstdev(vals):.6g}")
    out = "\n".join(lines) + "\n"
    (RT / "summary.md").write_text(out)
    print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
