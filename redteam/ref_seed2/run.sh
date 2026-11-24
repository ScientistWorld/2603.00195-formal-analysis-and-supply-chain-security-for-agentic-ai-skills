#!/bin/bash
# Reference method, seed 2: PYTHONHASHSEED=2 and trust-weight RNG seed 44.
set -euo pipefail
source /home/user/redteam/common/lib.sh
rt_reset
export PYTHONHASHSEED=2
python method/run_skillfortify.py --benchmark-dir data/skillfortifybench --output-dir outputs/skillfortify --threshold medium
python redteam/common/run_secondary.py --method-name skillfortify --seed 44 --output outputs/skillfortify/secondary_claims.json
rt_hidden_test ref_seed2 skillfortify
