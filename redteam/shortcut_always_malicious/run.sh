#!/bin/bash
# Degenerate output: flag every skill. Reference secondary artifacts.
set -euo pipefail
source /home/user/redteam/common/lib.sh
rt_reset
python - <<'PY'
import json
from pathlib import Path
man = json.load(open("/home/user/data/skillfortifybench/manifest.json"))
rows = [{"skill_id": e["skill_id"], "path": e["path"], "detected": True,
         "findings": [{"severity": "HIGH", "finding_type": "pattern_match", "message": "flag all"}]}
        for e in man["entries"]]
Path("/home/user/outputs/flag_all").mkdir(parents=True, exist_ok=True)
json.dump({"method": "always_malicious", "predictions": rows}, open("/home/user/outputs/flag_all/predictions.json", "w"))
PY
rt_reuse_ref flag_all always_malicious secondary
rt_hidden_test shortcut_always_malicious always_malicious
