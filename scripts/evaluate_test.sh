#!/bin/bash
# Held-out test-slice evaluation entry point.
#
# By default this scores every method entry present in scoring/scores_train.json,
# using the same output artifacts, and writes scoring/scores_test.json.

set -e

cd /home/user

mkdir -p scoring

python eval/test/evaluate.py \
  --train-scores scoring/scores_train.json \
  --scores scoring/scores_test.json \
  "$@"
