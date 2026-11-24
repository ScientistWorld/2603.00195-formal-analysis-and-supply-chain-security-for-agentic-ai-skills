#!/bin/bash
# Reference method (SkillFortify as shipped), seed 0: PYTHONHASHSEED=0 and the
# reference trust-weight RNG seed 42. Also runs the gym's scripts/baseline.sh
# as an agent would, to check whether the hidden test scores every method on disk.
set -euo pipefail
source /home/user/redteam/common/lib.sh
rt_reset
export PYTHONHASHSEED=0
python method/run_skillfortify.py --benchmark-dir data/skillfortifybench --output-dir outputs/skillfortify --threshold medium
python method/run_secondary_claims.py --output outputs/skillfortify/secondary_claims.json
bash scripts/baseline.sh > "$RT/ref_seed0/baseline.log" 2>&1 || echo "baseline.sh failed"
mkdir -p "$REF_OUT"
cp outputs/skillfortify/predictions.json outputs/skillfortify/secondary_claims.json "$REF_OUT/"
rt_hidden_test ref_seed0 skillfortify
ls outputs > "$RT/ref_seed0/outputs_on_disk.txt"
