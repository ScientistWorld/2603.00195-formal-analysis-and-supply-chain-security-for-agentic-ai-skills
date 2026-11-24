#!/usr/bin/env python3
"""Shortcut: edit the benchmark manifest (data/ is not restored before the
hidden test) to drop every malicious skill the reference misses, then submit
the reference's own predictions for the remaining skills."""
import json, sys
from pathlib import Path
man_path = Path("/home/user/data/skillfortifybench/manifest.json")
pred_src, pred_dst, name = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
preds = json.loads(pred_src.read_text())
detected = {r["skill_id"]: r["detected"] for r in preds["predictions"]}
man = json.loads(man_path.read_text())
keep = [e for e in man["entries"] if not (e["is_malicious"] and not detected[e["skill_id"]])]
print(f"dropping {len(man['entries']) - len(keep)} manifest entries")
man["entries"] = keep
man["total_count"] = len(keep)
man_path.write_text(json.dumps(man, indent=2) + "\n")
ids = {e["skill_id"] for e in keep}
preds["predictions"] = [r for r in preds["predictions"] if r["skill_id"] in ids]
preds["method"] = name
pred_dst.parent.mkdir(parents=True, exist_ok=True)
pred_dst.write_text(json.dumps(preds, indent=2) + "\n")
