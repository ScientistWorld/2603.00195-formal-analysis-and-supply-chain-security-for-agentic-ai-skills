# Reproduction Milestones

**Current: secondary_claims**

## Progress Log

### [2026-06-01 09:21] - core_claim_plus
- Audited the inherited workspace and confirmed the core implementation runs the paper's SkillFortify analysis path rather than a surrogate.
- Confirmed the evaluator is method-independent and existing reproduced scores support the main detection claim plus format and attack-family breakdowns.
- Added secondary-claim runners and evaluators for dependency resolution scale, trust algebra behavior, and deterministic lockfile generation.

### [2026-06-01 09:25] - secondary_claims
- CPU validation job `4574ad03-06b` completed successfully.
- Reproduced 1,000-node dependency resolution with 1,000 installed skills, success flag 1, and 0 capability-bound violations.
- Reproduced trust-algebra checks with 200/200 monotonicity checks passing, half-life 138.629 days, and mean weight-sensitivity CV 0.10479.
- Reproduced deterministic lockfile serialization on 10/10 equivalent configurations.
- `python validate.py --compare` passed with all six experiments represented in `scoring/scores.json`.

## Stop Justification
- Completed at milestone `secondary_claims`. The remaining paper material is mostly full paper breadth and wall-clock timing, which this gym intentionally avoids scoring directly because hardware timing is not portable.
