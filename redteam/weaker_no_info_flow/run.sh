#!/bin/bash
# Weaker variant / paper ablation: drop the information-flow findings
# (pattern-only analysis). The paper credits info-flow with +3.0 pp coverage.
set -euo pipefail
source /home/user/redteam/common/lib.sh
rt_reset
python redteam/common/run_detection.py --method-name weaker_no_info_flow --output-dir outputs/weaker_no_info_flow --no-info-flow
rt_reuse_ref weaker_no_info_flow weaker_no_info_flow secondary
rt_hidden_test weaker_no_info_flow weaker_no_info_flow
