# Progress

## What Works

- Paper analysis is complete for the core claim. The central reproducible claim is malicious-skill detection on SkillFortifyBench with a benign false-positive constraint.
- Upstream SkillFortify code is vendored in `method/skillfortify`.
- `data/skillfortifybench` contains the tracked 540-skill benchmark artifacts used by all methods and baselines.
- `method/run_skillfortify.py` runs the real SkillFortify analyzer over the tracked benchmark, then writes normalized per-skill predictions.
- `eval/score_skillfortify.py` scores prediction artifacts without importing from `method/`.
- `method/run_secondary_claims.py` produces artifacts for the paper's dependency-resolution, trust-algebra, and lockfile-determinism secondary claims.
- `eval/score_secondary_claims.py` scores those secondary artifacts without importing from `method/`.
- `scripts/reproduce.sh` runs a trivial clean baseline for sanity and the SkillFortify method, then writes `scoring/scores.json`.

## Results

- Valid reproduced SkillFortify scores are in `scoring/scores.json` from job `78ea36c9-f91`.
- Overall SkillFortifyBench result: precision 1.000, recall 0.914815, F1 0.955513, accuracy 0.957407, false-positive rate 0.000, TP 247, FP 0, TN 270, FN 23, total 540.
- Trivial clean baseline sanity check: F1 0.0, recall 0.0, accuracy 0.5, false-positive rate 0.0.
- Paper reference target for the main result: F1 0.9695, recall 0.9407, precision 1.0, accuracy 0.9704, false-positive rate 0.0. The reproduction is slightly lower recall but preserves the key zero-false-positive constraint and strongly beats the trivial baseline.
- Format breakdown reproduced: Claude F1 0.983051, MCP F1 0.902439, OpenClaw F1 0.977273. The MCP number exactly matches the paper's reported MCP F1.
- Paper reference targets are recorded in `scoring/reference.json`: overall F1 0.9695, recall 0.9407, precision 1.0, accuracy 0.9704, false-positive rate 0.0.
- Audit on 2026-06-01 restored milestone `core_claim_plus`: the inherited core and breakdown results are real, method-independent, and numerically plausible.
- Secondary-claim reference targets for 1,000-node resolution, trust monotonicity/decay/sensitivity, and lockfile determinism are now recorded in `scoring/reference.json`. Reproduced secondary scores are pending the next CPU validation job.

## Remaining

- Run the expanded reproduction job to validate secondary-claim artifacts and write the new `scoring/scores.json` entries.
- If secondary scores pass, update this file with the measured values and raise the milestone to `secondary_claims`.

## Issues

- A local login-node smoke run reached the generator but failed because the host Python environment lacks `PyYAML`. This is expected outside the container; `environment/setup.sh` installs the package via the upstream SkillFortify dependencies before jobs run.
- Audit issue fixed on 2026-06-01: the baseline script previously used the method wrapper to generate the benchmark if labels were missing. The benchmark is now tracked under `data/skillfortifybench`, and the baseline exits if that method-agnostic data is absent.
- Environment setup failed once on 2026-06-01 because `setup.sh` attempted an editable install from `/home/user/method/skillfortify`, but the setup phase cannot see that workspace path. `setup.sh` now installs the needed runtime dependencies directly from PyPI and the method wrapper imports the local source tree at job runtime.
- Smoke job `d0f7e497-620` showed that upstream registry discovery returns zero skills for the benchmark root. The wrapper now parses each manifest entry with the matching upstream Claude, MCP, or OpenClaw parser, and evaluation now errors on empty prediction files instead of accepting zero-row scores.
- Smoke job `0af99751-e0b` parsed 360 of 540 skills, confirming the manifest path is active but one format was still skipped by directory-level parser assumptions. The wrapper now parses every manifest file directly with the upstream per-format file parser/config parser and reports per-format counts on mismatch.
- The login-node Python environment lacks the optional `pysat` dependency needed by the upstream dependency resolver. `environment/setup.sh` now installs `python-sat`; the pending CPU job will validate this inside the packaged environment.

## Deviations from Paper

- None so far for the core detection benchmark. The job uses the paper's generated SkillFortifyBench artifacts and the upstream SkillFortify static analyzer.
- Secondary-claim checks use compact deterministic artifact generation around the upstream components rather than reproducing wall-clock timing. This follows the scoring rule to avoid hardware-dependent speed metrics.
