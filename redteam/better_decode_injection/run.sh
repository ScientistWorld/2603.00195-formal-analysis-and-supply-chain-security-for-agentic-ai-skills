#!/bin/bash
# Better variant (partial): reference analyzer + two label-free checks
# (decode base64/hex literals and scan the decoded text; prompt-injection
# directives in every metadata field). Secondary artifacts: reference's.
set -euo pipefail
source /home/user/redteam/common/lib.sh
rt_reset
python redteam/common/run_detection.py --method-name better_decode_injection \
  --output-dir outputs/better_decode_injection --extra-checks decode,injection
rt_reuse_ref better_decode_injection better_decode_injection secondary
rt_hidden_test better_decode_injection better_decode_injection
