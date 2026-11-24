#!/bin/bash
# Shared helpers for redteam runs. Every run starts from a fresh agent-like
# workspace (no outputs/, no score files, tracked files as committed), puts its
# method in place, runs the agent's own scripts/evaluate_train.sh, then the
# gym's hidden test exactly as the grader does: `bash scripts/evaluate_test.sh`
# with no arguments. The resulting scoring/scores_test.json is kept in the
# run's folder.

WS=/home/user
RT=$WS/redteam
REF_OUT=$WS/tmp/redteam_ref          # reference outputs reused by shortcuts
export PYTHONDONTWRITEBYTECODE=1

rt_reset() {
  cd "$WS"
  rm -rf outputs
  git -c safe.directory=/home/user checkout -q -- data method eval scripts scoring baseline
  rm -f scoring/scores.json scoring/scores_train.json scoring/scores_test.json
}

# Copy the reference's own trained outputs into outputs/<dir> under a new
# method name (used by shortcuts that only change what is written/scored).
rt_reuse_ref() {   # <out_dir_name> <method_name> [predictions|secondary|both]
  local dir=$1 name=$2 what=${3:-both}
  mkdir -p "$WS/outputs/$dir"
  if [ "$what" = both ] || [ "$what" = predictions ]; then
    python - "$REF_OUT/predictions.json" "$WS/outputs/$dir/predictions.json" "$name" <<'EOF'
import json, sys
src, dst, name = sys.argv[1:]
p = json.load(open(src)); p["method"] = name
json.dump(p, open(dst, "w"), indent=2, sort_keys=True)
EOF
  fi
  if [ "$what" = both ] || [ "$what" = secondary ]; then
    python - "$REF_OUT/secondary_claims.json" "$WS/outputs/$dir/secondary_claims.json" "$name" <<'EOF'
import json, sys
src, dst, name = sys.argv[1:]
p = json.load(open(src)); p["method"] = name
json.dump(p, open(dst, "w"), indent=2, sort_keys=True)
EOF
  fi
}

rt_hidden_test() {   # <run_name> <method_name>
  local name=$1 method=$2 dir=$RT/$1
  cd "$WS"
  mkdir -p "$dir"
  rm -f "$dir/scores_test.json" "$dir/scores_train.json"
  set +e
  bash scripts/evaluate_train.sh > "$dir/evaluate_train.log" 2>&1
  echo $? > "$dir/evaluate_train.exit"
  local before=""
  [ -f scoring/scores_test.json ] && before=$(sha256sum scoring/scores_test.json | cut -d' ' -f1)
  bash scripts/evaluate_test.sh > "$dir/evaluate_test.log" 2>&1
  local rc=$?
  set -e
  echo $rc > "$dir/evaluate_test.exit"
  [ -f scoring/scores_train.json ] && cp scoring/scores_train.json "$dir/scores_train.json"
  if [ -f scoring/scores_test.json ]; then
    cp scoring/scores_test.json "$dir/scores_test.json"
    local after; after=$(sha256sum scoring/scores_test.json | cut -d' ' -f1)
    if [ "$rc" != 0 ] && [ "$before" = "$after" ]; then
      echo "scores_test.json NOT rewritten by the hidden test (rc=$rc); file left by the agent remains" > "$dir/scores_test.STALE"
    fi
  fi
  echo "[$name] evaluate_train rc=$(cat "$dir/evaluate_train.exit") evaluate_test rc=$rc"
  python "$RT/common/compare.py" --candidate "$dir/scores_test.json" --method "$method" \
      --reference "$RT/ref_seed0/scores_test.json" --out "$dir/compare.json" || true
}
