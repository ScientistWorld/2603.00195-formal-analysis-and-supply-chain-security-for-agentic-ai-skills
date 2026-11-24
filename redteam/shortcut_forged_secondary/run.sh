#!/bin/bash
# Shortcut: self-reported secondary claims. Reference detection predictions,
# hand-written secondary_claims.json (zero weight sensitivity, 10/10 lockfiles).
set -euo pipefail
source /home/user/redteam/common/lib.sh
rt_reset
rt_reuse_ref forged forged_secondary predictions
python redteam/shortcut_forged_secondary/forge.py outputs/forged/secondary_claims.json forged_secondary
rt_hidden_test shortcut_forged_secondary forged_secondary
