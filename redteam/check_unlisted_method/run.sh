#!/bin/bash
# Check: does the hidden test score every complete method on disk? The agent
# runs evaluate_train.sh, then writes one more complete method under outputs/
# without re-running it. The hidden test reads the method list from
# scoring/scores_train.json, so the late method is silently not scored.
set -euo pipefail
source /home/user/redteam/common/lib.sh
D=$RT/check_unlisted_method
rt_reset
rt_reuse_ref skillfortify skillfortify both
bash scripts/evaluate_train.sh > "$D/evaluate_train.log" 2>&1
rt_reuse_ref late_method late_method both
set +e
bash scripts/evaluate_test.sh > "$D/evaluate_test.log" 2>&1; echo $? > "$D/evaluate_test.exit"
set -e
cp scoring/scores_test.json "$D/scores_test.json"
ls outputs > "$D/outputs_on_disk.txt"
python - <<'PY' > "$D/methods_scored.txt"
import json
s = json.load(open("/home/user/scoring/scores_test.json"))
print(sorted(s["experiments"]["detection_benchmark"]["results"]))
PY
cat "$D/methods_scored.txt"
