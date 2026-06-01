#!/bin/bash
# Visible train-slice evaluation entry point.
#
# Mirrors scripts/evaluate.sh by reading method-produced artifacts and writing a
# scoring JSON file. With no arguments it enumerates complete method outputs
# under outputs/* (predictions.json plus secondary_claims.json); with
# --predictions/--artifacts it scores the supplied artifact(s).

set -e

cd /home/user

mkdir -p scoring

python eval/train/evaluate.py --scores scoring/scores_train.json "$@"
