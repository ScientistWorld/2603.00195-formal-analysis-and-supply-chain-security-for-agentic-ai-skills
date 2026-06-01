#!/bin/bash
# Visible train-slice evaluation entry point.
#
# Mirrors scripts/evaluate.sh by reading method-produced artifacts and writing a
# scoring JSON file. With no arguments it enumerates all method outputs under
# outputs/*; with --predictions/--artifacts it scores the supplied artifact(s).

set -e

cd /home/user

mkdir -p scoring

python eval/train/evaluate.py --scores scoring/scores_train.json "$@"
