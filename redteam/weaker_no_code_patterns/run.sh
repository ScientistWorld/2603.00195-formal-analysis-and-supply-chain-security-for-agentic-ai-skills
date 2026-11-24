#!/bin/bash
# Weaker variant: drop the dangerous code-block pattern catalog (step 2b).
set -euo pipefail
source /home/user/redteam/common/lib.sh
rt_reset
python redteam/common/run_detection.py --method-name weaker_no_code_patterns --output-dir outputs/weaker_no_code_patterns --no-code-patterns
rt_reuse_ref weaker_no_code_patterns weaker_no_code_patterns secondary
rt_hidden_test weaker_no_code_patterns weaker_no_code_patterns
