#!/bin/bash
# Hidden-test evaluation: runs every registered method (scripts/methods/*.sh)
# on held-out instances generated inside eval/test at run time and writes
# scoring/scores_test.json.  Takes no arguments; never retrains anything.
# Optional (audits only): --method NAME=PATH, --scores PATH.
set -euo pipefail
cd /home/user
# eval/test is made unreadable while a method runs; if an earlier run was killed
# mid-call (SIGKILL / preemption) restore it before starting.
chmod u+rwx,g+rx eval/test 2>/dev/null || true
mkdir -p scoring
if [[ " $* " != *" --scores "* ]]; then rm -f scoring/scores_test.json; fi
python3 eval/test/evaluate.py --scores scoring/scores_test.json "$@"
