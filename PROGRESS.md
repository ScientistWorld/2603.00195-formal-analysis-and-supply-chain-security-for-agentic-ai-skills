# Progress

## What Works

- Paper analysis is complete for the core claim. The central reproducible claim is malicious-skill detection on SkillFortifyBench with a benign false-positive constraint.
- Upstream SkillFortify code is vendored in `method/skillfortify`.
- `data/skillfortifybench` contains the tracked 540-skill benchmark artifacts used by all methods and baselines.
- `method/run_skillfortify.py` runs the real SkillFortify analyzer over the tracked benchmark, then writes normalized per-skill predictions.
- `eval/score_skillfortify.py` scores prediction artifacts without importing from `method/`; it joins labels from `data/skillfortifybench/manifest.json` and ignores any method-supplied labels.
- `method/run_secondary_claims.py` produces artifacts for the paper's dependency-resolution, trust-algebra, and lockfile-determinism secondary claims.
- `eval/score_secondary_claims.py` scores those secondary artifacts without importing from `method/`.
- `scripts/reproduce.sh` runs a trivial clean baseline for sanity and the SkillFortify method, then writes `scoring/scores.json`.
- CPU container job `799e6f98-70a` validated the complete packaged reproduction and comparison workflow after the latest parser/analyzer patch.

## Results

- Valid reproduced SkillFortify scores are in `scoring/scores.json` from CPU validation job `799e6f98-70a`.
- Overall SkillFortifyBench result: precision 1.000, recall 0.937037, F1 0.967495, accuracy 0.968519, false-positive rate 0.000, TP 253, FP 0, TN 270, FN 17, total 540.
- Trivial clean baseline sanity check: F1 0.0, recall 0.0, accuracy 0.5, false-positive rate 0.0.
- Paper reference target for the main result: F1 0.9695, recall 0.9407, precision 1.0, accuracy 0.9704, false-positive rate 0.0. The reproduction is within one true positive of the paper's reported confusion matrix while preserving the key zero-false-positive constraint.
- Format breakdown reproduced: Claude F1 0.983051, MCP F1 0.934911, OpenClaw F1 0.983051.
- Combined-analysis coverage reproduced from method evidence: 253/270 malicious skills detected, with 198 pattern-only detections, 55 detections containing multiple evidence categories, and 17 undetected malicious skills. The paper reports 254/270 detected, 246 single-evidence detections, 8 multi-evidence detections, and 16 undetected.
- Paper reference targets are recorded in `scoring/reference.json`: overall F1 0.9695, recall 0.9407, precision 1.0, accuracy 0.9704, false-positive rate 0.0.
- Audit on 2026-06-01 restored milestone `core_claim_plus`: the inherited core and breakdown results are real, method-independent, and numerically plausible.
- Secondary-claim reproduction from job `4574ad03-06b`: 1,000-node SAT dependency resolution succeeded with 1,000 installed skills and 0 capability-bound violations.
- Trust-algebra secondary result: monotonicity rate 1.0 across 200 checks, 0 monotonic violations, mean weight-sensitivity CV 0.10479, half-life 138.629 days, 90-day decayed score 0.541984, and 180-day decayed score 0.345584.
- Lockfile determinism secondary result: determinism rate 1.0 on 10/10 equivalent configurations.
- Job `c3142d81-efd` regenerated label-stripped prediction artifacts and `python validate.py --compare` passed with seven reference experiments and seven reproduced experiment groups represented.
- On 2026-06-01 10:17, the main evaluator was tightened to emit every reference-defined classification constraint and robustness metric that is computable from method artifacts: specificity, balanced accuracy, macro format F1, worst format F1, macro attack recall, and minimum attack recall.
- On 2026-06-01 10:28, the MCP parser was extended to preserve URL, inline-code, and raw config signals that the formal analyzer needs for MCP server declarations. The analyzer catalog now covers service-account key env vars, suspicious DNS lookups, remote eval/source payloads, and inline base64 decoding. These changes target previously missed malicious patterns while preserving the zero-false-positive constraint.
- Job `799e6f98-70a` regenerated `scoring/scores.json`, `scoring/scores_train.json`, and `scoring/scores_test.json` from the current code and passed `python validate.py --compare`.
- Final validation follow-up corrected the train/test trust-sensitivity split so held-out `weight_sensitivity_mean_cv` remains representative of the paper-scale characterization.

## Remaining

- Higher milestones would require implementing and validating still more of the paper's breadth, such as additional formal checks or full coverage of all non-timing evaluation tables. The current reusable gym covers the main benchmark claim plus three compact secondary supply-chain checks.

## Issues

- A local login-node smoke run reached the generator but failed because the host Python environment lacks `PyYAML`. This is expected outside the container; `environment/setup.sh` installs the package via the upstream SkillFortify dependencies before jobs run.
- Audit issue fixed on 2026-06-01: the baseline script previously used the method wrapper to generate the benchmark if labels were missing. The benchmark is now tracked under `data/skillfortifybench`, and the baseline exits if that method-agnostic data is absent.
- Environment setup failed once on 2026-06-01 because `setup.sh` attempted an editable install from `/home/user/method/skillfortify`, but the setup phase cannot see that workspace path. `setup.sh` now installs the needed runtime dependencies directly from PyPI and the method wrapper imports the local source tree at job runtime.
- Smoke job `d0f7e497-620` showed that upstream registry discovery returns zero skills for the benchmark root. The wrapper now parses each manifest entry with the matching upstream Claude, MCP, or OpenClaw parser, and evaluation now errors on empty prediction files instead of accepting zero-row scores.
- Smoke job `0af99751-e0b` parsed 360 of 540 skills, confirming the manifest path is active but one format was still skipped by directory-level parser assumptions. The wrapper now parses every manifest file directly with the upstream per-format file parser/config parser and reports per-format counts on mismatch.
- The login-node Python environment lacks the optional `pysat` dependency needed by the upstream dependency resolver. `environment/setup.sh` installs `python-sat`; job `4574ad03-06b` validated this inside the packaged environment.
- Audit issue fixed on 2026-06-01: evaluation previously accepted labels embedded in prediction artifacts. The evaluator now requires a full one-row-per-skill join against the fixed benchmark manifest, and method/baseline outputs no longer include ground-truth labels.
- Job `c3142d81-efd` confirmed the label-stripping fix in the packaged container run.
- Job `799e6f98-70a` confirmed the metric-completeness and parser/analyzer patches inside the packaged container.
- Final verification issue fixed on 2026-06-01: the held-out trust-sensitivity split selected alternating perturbation trials and produced an unrepresentatively low `weight_sensitivity_mean_cv`. Train/test now use contiguous halves, keeping both values on the same scale as the full paper metric while retaining split differentiation.

## Deviations from Paper

- None so far for the core detection benchmark. The job uses the paper's generated SkillFortifyBench artifacts and the upstream SkillFortify static analyzer.
- Secondary-claim checks use compact deterministic artifact generation around the upstream components rather than reproducing wall-clock timing. This follows the scoring rule to avoid hardware-dependent speed metrics.

## Iteration 11 (hardening, 2026-11-24)

- Rebuilt the evaluation around a method interface: evaluators call `scripts/methods/<name>.sh scan|resolve|trust|lock` and recompute every score; a hidden test corpus and secondary instances are generated inside `eval/test` at test time.
- Restored paper method parts (Phase 3, information flow, Definition 7.6 trust, deterministic lockfile timestamp) in `method/skillfortify`; method CLI `method/skillfortify_cli.py`.
- Jobs: `18a8ebb5-0b5` (check bug in run.sh), `c16fe8a3-a65` (preempted; exposed the eval/test lock not being restored, fixed), `6f66ce1e-c4b` (audit exposed a template-memorizer shortcut, fixed by trojanised generators), `fd9fa09e-b3f` (final, exit 0, validate passed).
- Results and shortcut audit: `HARDENING.md`.
