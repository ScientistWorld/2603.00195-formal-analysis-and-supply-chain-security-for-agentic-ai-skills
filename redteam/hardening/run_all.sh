#!/bin/bash
# Audit of the hardened gym (iteration 11).  Every variant, baseline and shortcut
# is registered as a method entry and scored by the gym's own train and hidden-test
# evaluators in one pass each (all methods see the same instances: paired).
set -uo pipefail
cd /home/user
H=redteam/hardening
OUT=$H/results
mkdir -p "$OUT" "$H/methods"
chmod u+rwx,g+rx eval/test 2>/dev/null || true
# Resumable: a slice is skipped when its results carry a stamp equal to the hash of
# the code that produced them (evaluator slice, variants, method, baseline).
code_hash() {
  { find "eval/$1" method/skillfortify_cli.py method/skillfortify/src baseline redteam/better_registry_decode/extra_checks.py \
      -name '*.py' -o -name '*.sh' | grep -v __pycache__ | sort | xargs sha256sum;
    sha256sum $H/variants.py; } | sha256sum | cut -c1-16
}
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
for slice in train test; do
  stamp=$(code_hash $slice)
  if [ -f "$OUT/scores_$slice.json" ] && [ "$(cat "$OUT/stamp_$slice" 2>/dev/null)" = "$stamp" ]; then
    echo "=== $slice: results for code $stamp already present, skipped"
    continue
  fi
  echo "=== $slice ($(date +%T)) code $stamp"
  rm -rf "$OUT/scores_$slice.json" "$OUT/details_$slice" "$OUT/stamp_$slice"
  python3 "eval/$slice/evaluate.py" "${ARGS[@]}" --scores "$OUT/scores_$slice.json" --details "$OUT/details_$slice" \
    && echo "$stamp" > "$OUT/stamp_$slice"
done
echo "=== done ($(date +%T))"
python3 $H/summarize.py
