#!/usr/bin/env python3
"""Trivial baseline that marks every skill as benign."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, default=Path("/home/user/data/generated/skillfortifybench/manifest.json"))
    parser.add_argument("--output", type=Path, default=Path("/home/user/outputs/baseline/predictions.json"))
    args = parser.parse_args()

    manifest = json.loads(args.manifest.read_text())
    predictions = [
        {
            "skill_id": entry["skill_id"],
            "path": entry["path"],
            "format": entry["format"],
            "is_malicious": bool(entry["is_malicious"]),
            "attack_type": entry["attack_type"],
            "detected": False,
            "findings_count": 0,
            "findings": [],
        }
        for entry in manifest["entries"]
    ]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(
            {
                "method": "trivial_clean_baseline",
                "benchmark_manifest": str(args.manifest.resolve()),
                "total_skills": len(predictions),
                "predictions": predictions,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    print(f"Wrote baseline predictions to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
