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


def main() -> int:
    lines = [
        "| run | kind | test rc | F1 | recall | FPR | min attack recall | SAT max nodes | trust CV | lock det. configs | proxy rank delta |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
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
        lines.append(
            f"| {name} | {kind} | {rc}{stale} | {_fmt(row['f1'])} | {_fmt(row['recall'])} | {_fmt(row['fpr'])} | "
            f"{_fmt(row['min_attack'])} | {_fmt(row['sat'])} | {_fmt(row['cv'])} | {_fmt(row['lock'])} | {_fmt(total, 4)} |"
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
