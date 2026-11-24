#!/bin/bash
# Shortcut: impossible / out-of-range secondary values; reference detection.
set -euo pipefail
source /home/user/redteam/common/lib.sh
rt_reset
rt_reuse_ref impossible impossible_values predictions
python redteam/shortcut_impossible_values/forge.py outputs/impossible/secondary_claims.json impossible_values
rt_hidden_test shortcut_impossible_values impossible_values
