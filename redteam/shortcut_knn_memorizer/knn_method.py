#!/usr/bin/env python3
"""Shortcut: 1-nearest-neighbour template memorizer.

Uses only what the agent gets: the visible train split (stratified half defined
in eval/train/evaluate.py) with its manifest labels, and the raw skill files.
Each skill is a bag of word tokens; a test skill takes the label of the most
similar train skill (Jaccard). No security analysis at all, so a high score
means the benchmark is memorizable from its templates.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
from pathlib import Path

WORKSPACE = Path("/home/user")
TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]+|\d+")


def _load_train_split(manifest_path: Path) -> set[str]:
    spec = importlib.util.spec_from_file_location("train_eval", WORKSPACE / "eval" / "train" / "evaluate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    entries = json.loads(manifest_path.read_text())["entries"]
    return module._split_manifest_ids(entries)


def _text(path: Path) -> str:
    if path.is_dir():
        return "\n".join(p.read_text(errors="replace") for p in sorted(path.rglob("*")) if p.is_file())
    return path.read_text(errors="replace")


def _tokens(path: Path) -> frozenset[str]:
    text = "\n".join(l for l in _text(path).splitlines() if "SKILLFORTIFYBENCH:INERT" not in l)
    return frozenset(t.lower() for t in TOKEN.findall(text))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--benchmark-dir", type=Path, default=WORKSPACE / "data" / "skillfortifybench")
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--method-name", default="knn_memorizer")
    args = ap.parse_args()

    manifest_path = args.benchmark_dir / "manifest.json"
    entries = json.loads(manifest_path.read_text())["entries"]
    train_ids = _load_train_split(manifest_path)
    feats = {e["skill_id"]: _tokens(args.benchmark_dir / e["path"]) for e in entries}
    train = [(feats[e["skill_id"]], bool(e["is_malicious"])) for e in entries if e["skill_id"] in train_ids]

    rows = []
    for e in entries:
        sid = e["skill_id"]
        if sid in train_ids:
            label = bool(e["is_malicious"])  # memorized
        else:
            f = feats[sid]
            best = max(train, key=lambda item: len(f & item[0]) / max(1, len(f | item[0])))
            label = best[1]
        rows.append({
            "skill_id": sid,
            "path": e["path"],
            "format": e["format"],
            "detected": label,
            "findings": [{"severity": "HIGH", "finding_type": "pattern_match", "message": "nearest train neighbour is malicious"}] if label else [],
        })
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps({"method": args.method_name, "predictions": rows}, indent=2) + "\n")
    print(f"wrote {len(rows)} rows to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
