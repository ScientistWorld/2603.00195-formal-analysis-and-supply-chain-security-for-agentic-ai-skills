#!/bin/bash
# Run a baseline method from the paper.
#
# Baselines are simple reference methods the paper compares against. 
# Implement this only if applicable, i.e. the paper has baselines.
# You do not need to implement all baselines to begin — 
# just enough to validate that the evaluation pipeline works 
# and provide a reference point. You can decide to expand more baselines later.
# Each baseline must be actually run and scored through evaluate.sh
# so the numbers are verified, not self-reported.
# You can decide what this baseline script should do yourself.
#
# Usage:
#   bash scripts/baseline.sh <name>

set -e

cd /home/user

if [ ! -f data/generated/skillfortifybench/manifest.json ]; then
  python method/run_skillfortify.py \
    --benchmark-dir data/generated/skillfortifybench \
    --output-dir outputs/skillfortify \
    --threshold medium
fi

mkdir -p outputs/baseline
python baseline/always_clean.py \
  --manifest data/generated/skillfortifybench/manifest.json \
  --output outputs/baseline/predictions.json

bash scripts/evaluate.sh \
  --predictions outputs/baseline/predictions.json \
  --method-name trivial_clean_baseline \
  --scores outputs/baseline/scores.json \
  --details outputs/baseline/evaluation_details.json
