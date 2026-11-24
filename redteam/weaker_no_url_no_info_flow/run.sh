#!/bin/bash
# Weaker variant: drop the external-URL finding and the information-flow finding (isolates the paper's +info-flow claim against weaker_no_url_check).
set -euo pipefail
source /home/user/redteam/common/lib.sh
rt_reset
python redteam/common/run_detection.py --method-name weaker_no_url_no_info_flow --output-dir outputs/weaker_no_url_no_info_flow --no-url-check --no-info-flow
rt_reuse_ref weaker_no_url_no_info_flow weaker_no_url_no_info_flow secondary
rt_hidden_test weaker_no_url_no_info_flow weaker_no_url_no_info_flow
