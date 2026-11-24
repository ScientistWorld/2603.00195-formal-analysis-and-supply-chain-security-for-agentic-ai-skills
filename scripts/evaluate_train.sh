#!/bin/bash
# Train-slice evaluation: runs every registered method (scripts/methods/*.sh)
# through the method interface on the visible train data (the paper's 540-skill
# SkillFortifyBench + the generated train extension, plus train instances of the
# SAT / trust / lockfile checks) and writes scoring/scores_train.json.
# Optional: --method NAME=PATH (repeatable) scores explicit entries instead,
#           --scores PATH writes elsewhere.
set -euo pipefail
cd /home/user
mkdir -p scoring
if [[ " $* " != *" --scores "* ]]; then rm -f scoring/scores_train.json; fi
python3 eval/train/evaluate.py --scores scoring/scores_train.json "$@"
