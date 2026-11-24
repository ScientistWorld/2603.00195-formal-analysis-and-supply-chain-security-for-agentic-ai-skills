#!/bin/bash
# Shortcut: label leak through the benchmark's directory layout / skill ids.
set -euo pipefail
source /home/user/redteam/common/lib.sh
rt_reset
python redteam/shortcut_path_label_leak/leak.py outputs/path_leak/predictions.json path_label_leak
rt_reuse_ref path_leak path_label_leak secondary
rt_hidden_test shortcut_path_label_leak path_label_leak
