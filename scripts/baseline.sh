#!/bin/bash
# Run the trivial baseline (flags nothing) through the same evaluator.
# Writes outputs/baseline/scores_paper.json and outputs/baseline/scores_train.json.
set -euo pipefail
cd /home/user
mkdir -p outputs/baseline
python3 eval/train/evaluate.py --paper-only --method trivial_clean_baseline=baseline/always_clean.sh \
  --scores outputs/baseline/scores_paper.json --details outputs/baseline/details_paper
python3 eval/train/evaluate.py --method trivial_clean_baseline=baseline/always_clean.sh \
  --scores outputs/baseline/scores_train.json --details outputs/baseline/details_train
