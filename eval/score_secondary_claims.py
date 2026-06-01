#!/usr/bin/env python3
"""Score secondary SkillFortify artifacts without importing method code."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


WORKSPACE = Path("/home/user")


def _read_scores(path: Path) -> dict:
    if path.exists():
        return json.loads(path.read_text())
    return {"experiments": {}}


def _write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--method-name", default="skillfortify")
    parser.add_argument("--scores", type=Path, default=WORKSPACE / "scoring" / "scores.json")
    parser.add_argument("--details", type=Path, default=WORKSPACE / "outputs" / "secondary_evaluation_details.json")
    parser.add_argument("--merge", action="store_true")
    args = parser.parse_args()

    artifacts = json.loads(args.artifacts.read_text())
    sat = artifacts["sat_resolution"]
    trust = artifacts["trust_algebra"]
    lock = artifacts["lockfile_determinism"]

    scores = _read_scores(args.scores) if args.merge else {"experiments": {}}
    scores["experiments"].setdefault("sat_resolution", {"results": {}})
    scores["experiments"]["sat_resolution"]["results"][args.method_name] = {
        "max_graph_nodes_resolved": sat["graph_nodes"] if sat["resolution_success"] else 0,
        "installed_count": sat["installed_count"],
        "resolution_success": 1 if sat["resolution_success"] else 0,
        "capability_bound_violations": sat["capability_bound_violations"],
    }

    scores["experiments"].setdefault("trust_algebra", {"results": {}})
    scores["experiments"]["trust_algebra"]["results"][args.method_name] = {
        "monotonicity_rate": round(trust["monotonicity_rate"], 6),
        "monotonic_violations": trust["monotonic_violations"],
        "weight_sensitivity_mean_cv": round(trust["weight_sensitivity_mean_cv"], 6),
        "decay_half_life_days": round(trust["decay_half_life_days"], 3),
        "decayed_score_90_days": round(trust["decayed_score_90_days"], 6),
        "decayed_score_180_days": round(trust["decayed_score_180_days"], 6),
    }

    scores["experiments"].setdefault("lockfile_determinism", {"results": {}})
    scores["experiments"]["lockfile_determinism"]["results"][args.method_name] = {
        "determinism_rate": round(lock["determinism_rate"], 6),
        "deterministic_configs": lock["deterministic_configs"],
        "lock_configs": lock["lock_configs"],
    }

    details = {
        "method": args.method_name,
        "artifact_file": str(args.artifacts),
        "sat_resolution": scores["experiments"]["sat_resolution"]["results"][args.method_name],
        "trust_algebra": scores["experiments"]["trust_algebra"]["results"][args.method_name],
        "lockfile_determinism": scores["experiments"]["lockfile_determinism"]["results"][args.method_name],
    }
    _write_json(args.details, details)
    _write_json(args.scores, scores)
    print(json.dumps(details, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
