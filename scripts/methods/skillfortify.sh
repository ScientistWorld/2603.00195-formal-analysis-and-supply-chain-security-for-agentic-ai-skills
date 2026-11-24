#!/bin/bash
# Method entry point: SkillFortify (the paper's method, reproduced).
#
# Every file scripts/methods/<name>.sh is a method the evaluators score.
# Interface (called with the workspace root as working directory):
#   bash scripts/methods/<name>.sh scan    <input_dir>  <output.json>
#   bash scripts/methods/<name>.sh resolve <input.json> <output.json>
#   bash scripts/methods/<name>.sh trust   <input.json> <output.json>
#   bash scripts/methods/<name>.sh lock    <input.json> <output_dir>
# See briefing/evaluation.md for the input and output formats.
set -euo pipefail
exec python3 "$(dirname "$0")/../../method/skillfortify_cli.py" "$@"
