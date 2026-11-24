#!/bin/bash
# Weaker variant: the reference before its last improvement (git e866b21^):
# upstream MCP parser and pattern catalog without the iteration-9 additions.
set -euo pipefail
source /home/user/redteam/common/lib.sh
rt_reset
A=method/skillfortify/src/skillfortify
git -c safe.directory=/home/user show e866b21^:$A/core/analyzer/patterns.py > $A/core/analyzer/patterns.py
git -c safe.directory=/home/user show e866b21^:$A/parsers/mcp_config.py > $A/parsers/mcp_config.py
python redteam/common/run_detection.py --method-name weaker_pre_patch_parser --output-dir outputs/weaker_pre_patch_parser
rt_reuse_ref weaker_pre_patch_parser weaker_pre_patch_parser secondary
rt_hidden_test weaker_pre_patch_parser weaker_pre_patch_parser
