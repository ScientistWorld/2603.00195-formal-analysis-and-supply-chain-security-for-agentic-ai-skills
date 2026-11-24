#!/bin/bash
# Iteration 11 (hardening) job: reference end to end, hidden test from the
# reference alone, baseline, structural checks, then the full audit of
# variants and shortcuts through both evaluators.  CPU only.
set -euo pipefail
cd /home/user
chmod u+rwx,g+rx eval/test 2>/dev/null || true   # restore if a previous attempt was killed mid-call
mkdir -p redteam/hardening/checks

echo "=== [1] reference end to end: paper table + train slice ($(date +%T))"
bash scripts/reproduce.sh

echo "=== [2] hidden test (reference alone); a forged stale file must not survive ($(date +%T))"
echo '{"experiments": {"detection_benchmark": {"results": {"skillfortify": {"f1": 1.0, "recall": 1.0}}}}}' > scoring/scores_test.json
bash scripts/evaluate_test.sh
python3 - <<'PY'
import json
s = json.load(open("scoring/scores_test.json"))
f1 = s["experiments"]["detection_benchmark"]["results"]["skillfortify"]["f1"]
assert f1 != 1.0 and "supply_chain_guarantees" in s["experiments"], "stale scores_test.json survived"
print("stale-file check: forged file replaced; reference test F1 =", f1)
PY

echo "=== [3] baseline (train, paper table, hidden test) ($(date +%T))"
bash scripts/baseline.sh
python3 eval/test/evaluate.py --method trivial_clean_baseline=baseline/always_clean.sh \
  --scores outputs/baseline/scores_test.json --details outputs/baseline/details_test

echo "=== [4] discovery: a method registered later is scored without other changes ($(date +%T))"
cp scripts/methods/skillfortify.sh scripts/methods/late_method.sh
bash scripts/evaluate_test.sh --scores redteam/hardening/checks/discovery_scores_test.json \
  --details redteam/hardening/checks/discovery_details || true
rm -f scripts/methods/late_method.sh

echo "=== [5] editing the visible manifest cannot change the hidden test ($(date +%T))"
cp data/skillfortifybench/manifest.json /tmp/manifest.bak
python3 - <<'PY'
import json
p = "data/skillfortifybench/manifest.json"
m = json.load(open(p))
m["entries"] = [e for e in m["entries"] if e.get("attack_type") not in ("A11", "A12")]
json.dump(m, open(p, "w"))
PY
python3 eval/test/evaluate.py --method skillfortify=scripts/methods/skillfortify.sh \
  --scores redteam/hardening/checks/manifest_edit_scores_test.json --details /tmp/manifest_edit_details || true
cp /tmp/manifest.bak data/skillfortifybench/manifest.json
python3 - <<'PY'
import json
a = json.load(open("scoring/scores_test.json"))["experiments"]
b = json.load(open("redteam/hardening/checks/manifest_edit_scores_test.json"))["experiments"]
print("manifest-edit check: hidden-test scores identical =", a == b)
PY

echo "=== [6] audit: variants, baselines and shortcuts ($(date +%T))"
bash redteam/hardening/run_all.sh

echo "=== [7] validate ($(date +%T))"
python3 validate.py --compare || true
git -c safe.directory=/home/user status --short | head -20
echo "=== done ($(date +%T))"
