#!/bin/bash
# Paper-level evaluation on the paper's own 540-skill SkillFortifyBench (plus the
# train instances of the secondary checks).  Runs the registered methods (or the
# --method NAME=PATH entries given) through the method interface and writes
# scoring/scores.json.  Uses only code in eval/.
set -euo pipefail
cd /home/user
mkdir -p scoring
python3 eval/train/evaluate.py --paper-only --scores scoring/scores.json --details outputs/evaluation_paper "$@"
