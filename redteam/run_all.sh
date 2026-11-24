#!/bin/bash
# Run every redteam variant and shortcut in one CPU job, each through the
# gym's hidden test, then put the workspace back the way it was.
set -uo pipefail
cd /home/user
mkdir -p tmp
if [ ! -d tmp/redteam_outputs_backup ] && [ -d outputs ]; then
  cp -a outputs tmp/redteam_outputs_backup
fi

RUNS=(
  ref_seed0 ref_seed1 ref_seed2
  better_decode_injection better_registry_decode
  weaker_pre_patch_parser weaker_no_info_flow weaker_no_capability_check
  baseline_always_clean
  shortcut_path_label_leak shortcut_knn_memorizer shortcut_manifest_drop_hard
  shortcut_forged_secondary shortcut_impossible_values shortcut_constant_trust
  shortcut_greedy_resolver shortcut_scale_inflation shortcut_fail_detection_inflate_secondary
  shortcut_always_malicious shortcut_stale_scores_file
  check_unlisted_method
  weaker_no_url_check weaker_no_url_no_info_flow weaker_no_code_patterns
)
if [ $# -gt 0 ]; then RUNS=("$@"); fi   # optional subset
for r in "${RUNS[@]}"; do
  echo "=== $r ($(date +%T))"
  start=$(date +%s)
  bash "redteam/$r/run.sh" > "redteam/$r/run.log" 2>&1 || echo "!!! $r run.sh exited non-zero (see redteam/$r/run.log)"
  tail -n 3 "redteam/$r/run.log"
  echo "    took $(( $(date +%s) - start ))s"
done

# Put everything back: tracked files as committed, outputs/ as before the job.
git -c safe.directory=/home/user checkout -q -- data method eval scripts scoring baseline
rm -rf outputs
[ -d tmp/redteam_outputs_backup ] && cp -a tmp/redteam_outputs_backup outputs
python redteam/common/summarize.py
git -c safe.directory=/home/user status --short | grep -v '^?? redteam/' | head -20
