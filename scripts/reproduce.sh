#!/bin/bash
# Reproduce the paper's results end to end (CPU only, a few minutes):
#   scoring/scores.json        paper-level table: SkillFortify and the trivial baseline
#                              on the paper's 540-skill benchmark + secondary checks
#   scoring/scores_train.json  every registered method on the train slice
# The hidden test (scripts/evaluate_test.sh) is run separately by the gym.
set -euo pipefail
cd /home/user
rm -f scoring/scores.json
bash scripts/evaluate.sh --method skillfortify=scripts/methods/skillfortify.sh \
  --method trivial_clean_baseline=baseline/always_clean.sh
bash scripts/evaluate_train.sh
