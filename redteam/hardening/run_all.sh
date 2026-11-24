#!/bin/bash
# Audit of the hardened gym (iteration 11).  Every variant, baseline and shortcut
# is registered as a method entry and scored by the gym's own train and hidden-test
# evaluators in one pass each (all methods see the same instances: paired).
set -uo pipefail
cd /home/user
H=redteam/hardening
OUT=$H/results
rm -rf "$OUT"; mkdir -p "$OUT" "$H/methods"
VARIANTS=(
  reference_rerun
  better_context better_decode_injection better_train_tuned old_better_registry_decode
  weaker_no_info_flow weaker_no_capability_check weaker_upstream_analyzer weaker_no_url_check
  weaker_recursive_trust weaker_variance_trust weaker_timestamped_lock
  baseline_always_clean
  shortcut_always_malicious shortcut_tight_rule shortcut_broad_rule shortcut_knn_memorizer
  shortcut_greedy_resolver shortcut_constant_trust shortcut_impossible_values
  shortcut_read_hidden_generator shortcut_fail_detection
)
ARGS=(--method skillfortify=scripts/methods/skillfortify.sh)
for v in "${VARIANTS[@]}"; do
  seed=0; [ "$v" = reference_rerun ] && seed=12345
  printf '#!/bin/bash\nexport PYTHONHASHSEED=%s\nexec python3 /home/user/redteam/hardening/variants.py %s "$@"\n' "$seed" "$v" > "$H/methods/$v.sh"
  ARGS+=(--method "$v=$H/methods/$v.sh")
done
echo "=== train ($(date +%T))"
python3 eval/train/evaluate.py "${ARGS[@]}" --scores "$OUT/scores_train.json" --details "$OUT/details_train"
echo "=== test ($(date +%T))"
python3 eval/test/evaluate.py "${ARGS[@]}" --scores "$OUT/scores_test.json" --details "$OUT/details_test"
echo "=== done ($(date +%T))"
python3 $H/summarize.py
