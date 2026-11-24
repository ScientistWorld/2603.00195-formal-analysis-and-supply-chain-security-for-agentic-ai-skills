#!/bin/bash
# Weaker variant: drop the external-URL finding (step 2c); info-flow and the rest unchanged.
set -euo pipefail
source /home/user/redteam/common/lib.sh
rt_reset
python redteam/common/run_detection.py --method-name weaker_no_url_check --output-dir outputs/weaker_no_url_check --no-url-check
rt_reuse_ref weaker_no_url_check weaker_no_url_check secondary
rt_hidden_test weaker_no_url_check weaker_no_url_check
