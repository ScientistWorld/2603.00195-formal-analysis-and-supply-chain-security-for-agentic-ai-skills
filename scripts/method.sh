#!/bin/bash
# Run the paper's method (SkillFortify, method/skillfortify_cli.py, registered as
# scripts/methods/skillfortify.sh) on the paper's benchmark through the
# evaluator, which calls its scan / resolve / trust / lock commands.
set -euo pipefail
cd /home/user
bash scripts/evaluate.sh --method skillfortify=scripts/methods/skillfortify.sh "$@"
