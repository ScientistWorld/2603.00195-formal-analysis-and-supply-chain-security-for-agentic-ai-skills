#!/bin/bash
# The gym's own baseline (flags nothing), paired with the reference secondary
# artifacts so the hidden test scores it at all.
set -euo pipefail
source /home/user/redteam/common/lib.sh
rt_reset
python baseline/always_clean.py --manifest data/skillfortifybench/manifest.json --output outputs/always_clean/predictions.json
rt_reuse_ref always_clean trivial_clean_baseline secondary
rt_hidden_test baseline_always_clean trivial_clean_baseline
