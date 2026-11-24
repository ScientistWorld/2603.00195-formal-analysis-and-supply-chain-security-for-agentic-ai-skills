#!/bin/bash
# Reference method, seed 1: PYTHONHASHSEED=1 and trust-weight RNG seed 43.
set -euo pipefail
source /home/user/redteam/common/lib.sh
rt_reset
export PYTHONHASHSEED=1
python method/run_skillfortify.py --benchmark-dir data/skillfortifybench --output-dir outputs/skillfortify --threshold medium
python redteam/common/run_secondary.py --method-name skillfortify --seed 43 --output outputs/skillfortify/secondary_claims.json
rt_hidden_test ref_seed1 skillfortify
