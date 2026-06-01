#!/bin/bash
# Run the paper's proposed method.
#
# This script trains/runs the paper's method using code in method/.
#
# Usage:
#   bash scripts/method.sh

set -e

cd /home/user

mkdir -p outputs/skillfortify

python method/run_skillfortify.py \
  --benchmark-dir data/generated/skillfortifybench \
  --output-dir outputs/skillfortify \
  --threshold medium

bash scripts/evaluate.sh \
  --predictions outputs/skillfortify/predictions.json \
  --method-name skillfortify \
  --merge
