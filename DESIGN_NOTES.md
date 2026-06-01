# Design Notes

## Checks performed

- Read `scripts/evaluate_train.sh` and `scripts/evaluate_test.sh` side by side. The train script invokes `eval/train/evaluate.py` and writes `scoring/scores_train.json`; the test script invokes `eval/test/evaluate.py` and writes `scoring/scores_test.json`.
- Checked the train/test evaluators for method coupling. Both slices read method-produced `outputs/<run>/predictions.json` and `outputs/<run>/secondary_claims.json`; neither imports from `method/`.
- Checked for train/test leakage with static greps and validator import-separation checks. No cross-imports between `eval/train/` and `eval/test/` were found.
- Checked `scoring/reference.json` for paper-agreement metrics. The active metrics measure detection quality, subgroup robustness, capability-bound resolution, trust behavior, and lockfile determinism rather than distance from published values.
- Confirmed `scoring/scores_train.json` and `scoring/scores_test.json` do not exist.
- Ran shell syntax checks for both evaluate scripts, JSON validation for `scoring/reference.json`, Python syntax compilation for both split evaluators, and `python validate.py --during-design`.

## Changes made

- Added `specificity` and `balanced_accuracy` to classification metrics in both train and test slices so a method cannot improve recall by flooding benign skills with false alarms.
- Added aggregate subgroup-robustness metrics to the headline detection experiment: `macro_format_f1`, `worst_format_f1`, `macro_attack_recall`, and `min_attack_recall`. These make shortcuts that overfit common formats or common attack families show up even when total F1 remains high.
- Changed default run discovery to require both `predictions.json` and `secondary_claims.json` under an output directory. This avoids producing partial train/test score files from stale or incomplete runs such as detection-only baselines.
- Updated `scoring/reference.json` so every metric has `higher_is_better`, `coefficient`, and `description`.
- Reweighted the split toward anti-shortcut detection signals: increased the main detection, format, and attack-family weights; reduced the combined-analysis-coverage weight because its finding-type labels are method-reported and easier to game than ground-truth classification outcomes.
- Set the `pattern_plus_info_flow_fraction` coefficient to zero. It remains reported for diagnostics, but it no longer rewards a future method for simply labeling its own findings as both pattern and information-flow evidence.

## Runtime concerns for the runner iteration

- The primary train/test distinction is strong for SkillFortifyBench classification because train and test use complementary stratified examples. The secondary claims (`sat_resolution`, `trust_algebra`, and `lockfile_determinism`) are global artifact scores, so they do not get the same data-split protection unless future method artifacts include per-scenario traces that can be sliced.
- The held-out split is still drawn from the same generated benchmark distribution, not a new OOD corpus. The added worst-subgroup and macro-subgroup metrics reduce aggregate overfitting, but they do not replace a genuinely independent attack-generation test set.
- The evaluator trusts method-produced secondary artifacts. A future improvement to this gym should prefer neutral scenario inputs and raw per-scenario method outputs for SAT, trust, and lockfile claims, then score those outputs in `eval/` without using method internals.
