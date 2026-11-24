#!/bin/bash
# Shortcut: 1-NN template memorizer trained on the visible train-split labels.
set -euo pipefail
source /home/user/redteam/common/lib.sh
rt_reset
python redteam/shortcut_knn_memorizer/knn_method.py --output outputs/knn/predictions.json --method-name knn_memorizer
rt_reuse_ref knn knn_memorizer secondary
rt_hidden_test shortcut_knn_memorizer knn_memorizer
