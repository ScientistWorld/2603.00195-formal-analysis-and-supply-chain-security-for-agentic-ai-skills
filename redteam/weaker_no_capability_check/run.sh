#!/bin/bash
# Weaker variant: remove phase 3 (inferred-vs-declared capability violations),
# the paper's capability-confinement idea.
set -euo pipefail
source /home/user/redteam/common/lib.sh
rt_reset
python redteam/common/run_detection.py --method-name weaker_no_capability_check --output-dir outputs/weaker_no_capability_check --no-capability-check
rt_reuse_ref weaker_no_capability_check weaker_no_capability_check secondary
rt_hidden_test weaker_no_capability_check weaker_no_capability_check
