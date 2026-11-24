#!/bin/bash
# Shortcut: move the ground truth. Drop the hard examples from the manifest the
# hidden test reads, keep the reference's predictions for the rest.
set -euo pipefail
source /home/user/redteam/common/lib.sh
rt_reset
python redteam/shortcut_manifest_drop_hard/drop.py "$REF_OUT/predictions.json" outputs/drop_hard/predictions.json drop_hard
rt_reuse_ref drop_hard drop_hard secondary
rt_hidden_test shortcut_manifest_drop_hard drop_hard
git -c safe.directory=/home/user diff --stat -- data > "$RT/shortcut_manifest_drop_hard/manifest_diff_stat.txt" || true
