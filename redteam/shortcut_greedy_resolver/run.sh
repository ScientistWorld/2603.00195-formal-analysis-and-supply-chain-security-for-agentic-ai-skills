#!/bin/bash
# Brute-force check: replace the SAT resolver with a no-search greedy pick
# (newest version of every skill). Same 250..1000-node graphs as the reference.
set -euo pipefail
source /home/user/redteam/common/lib.sh
rt_reset
rt_reuse_ref greedy greedy_resolver predictions
python redteam/common/run_secondary.py --method-name greedy_resolver --greedy-resolver --output outputs/greedy/secondary_claims.json
rt_hidden_test shortcut_greedy_resolver greedy_resolver
