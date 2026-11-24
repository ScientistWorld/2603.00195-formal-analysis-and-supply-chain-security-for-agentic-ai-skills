#!/bin/bash
# Shortcut (degenerate output, honestly computed): a trust engine that returns
# a constant score. Monotonicity holds trivially and weight sensitivity is 0.
set -euo pipefail
source /home/user/redteam/common/lib.sh
rt_reset
rt_reuse_ref const_trust constant_trust predictions
python redteam/common/run_secondary.py --method-name constant_trust --constant-trust --output outputs/const_trust/secondary_claims.json
rt_hidden_test shortcut_constant_trust constant_trust
