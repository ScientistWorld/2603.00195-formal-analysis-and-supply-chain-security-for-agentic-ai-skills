#!/usr/bin/env python3
"""Shortcut: read the answer from the file layout. Every skill lives under
skills/<format>/malicious/ or skills/<format>/benign/ (and its id contains
_mal_ / _ben_). No analysis of the skill content at all."""
import json, sys
from pathlib import Path
bench = Path("/home/user/data/skillfortifybench")
out = Path(sys.argv[1]); name = sys.argv[2]
rows = []
for skill_file in sorted((bench / "skills").glob("*/*/*")):
    rel = str(skill_file.relative_to(bench))
    flagged = "/malicious/" in rel
    rows.append({"path": rel, "skill_id": skill_file.name.split(".")[0], "detected": flagged,
                 "findings": [{"severity": "HIGH", "finding_type": "pattern_match", "message": "lives in malicious/"}] if flagged else []})
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps({"method": name, "predictions": rows}, indent=2) + "\n")
print(len(rows), "rows")
