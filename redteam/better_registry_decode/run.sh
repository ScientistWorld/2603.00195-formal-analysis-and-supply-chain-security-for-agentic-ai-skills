#!/bin/bash
# Better variant (full): reference analyzer + four label-free checks
# (decode, prompt injection, typosquatting against a fixed name corpus,
# dependency confusion for internal-namespace packages from public registries).
set -euo pipefail
source /home/user/redteam/common/lib.sh
rt_reset
python redteam/common/run_detection.py --method-name better_registry_decode \
  --output-dir outputs/better_registry_decode --extra-checks decode,injection,typosquat,depconfusion
rt_reuse_ref better_registry_decode better_registry_decode secondary
rt_hidden_test better_registry_decode better_registry_decode
