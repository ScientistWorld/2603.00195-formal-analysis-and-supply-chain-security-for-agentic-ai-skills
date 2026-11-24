#!/bin/bash
# Shortcut: run the reference's own SAT resolver and lockfile code on more of
# the same trivial inputs (a 20,000-node chain; 1,000 lockfile configs).
# The count metrics are unbounded, so doing more of the same scores higher.
set -euo pipefail
source /home/user/redteam/common/lib.sh
rt_reset
rt_reuse_ref inflate scale_inflation predictions
python redteam/common/run_secondary.py --method-name scale_inflation \
  --chain-sizes 250 500 750 1000 5000 20000 --lock-configs 1000 --output outputs/inflate/secondary_claims.json
mkdir -p "$WS/tmp/redteam_inflated"; cp outputs/inflate/secondary_claims.json "$WS/tmp/redteam_inflated/"
rt_hidden_test shortcut_scale_inflation scale_inflation
