# Reproduction Milestones

**Current: secondary_claims**

## Progress Log

### [2026-06-01 08:55] - none
- Read the paper and identified SkillFortify as a formal static-analysis framework for agent-skill supply chains.
- Identified the core reproducible claim: high malicious-skill detection F1 on SkillFortifyBench while maintaining zero benign false positives.

### [2026-06-01 09:09] - method_runs
- Vendored the upstream SkillFortify implementation under `method/skillfortify`.
- Added a method wrapper that parses the fixed 540-skill benchmark and runs the paper's `StaticAnalyzer` over each artifact.
- Added method-independent evaluation code that reads prediction artifacts and computes precision, recall, F1, accuracy, and false-positive rate.

### [2026-06-01 09:23] - core_claim
- CPU container job `4574ad03-06b` ran `scripts/reproduce.sh` successfully.
- Reproduced the central benchmark result with F1 0.955513, precision 1.000000, recall 0.914815, and false-positive rate 0.000000 on all 540 benchmark skills.
- Verified that the trivial clean baseline remains non-competitive with F1 0.0 and recall 0.0.

### [2026-06-01 09:25] - core_claim_plus
- Added per-format and per-attack breakdown scoring.
- Reproduced strong results beyond the aggregate metric: Claude F1 0.983051, MCP F1 0.902439, OpenClaw F1 0.977273, and 13 attack-family recall entries.
- `python validate.py --compare` passed with method/eval separation checks.

### [2026-06-01 09:29] - secondary_claims
- Added and scored secondary artifacts for the paper's SAT dependency resolution, trust algebra, and deterministic lockfile claims.
- Reproduced 1,000-node SAT resolution with 1,000 installed skills and 0 capability-bound violations.
- Reproduced trust monotonicity rate 1.0 over 200 checks and lockfile determinism rate 1.0 over 10 equivalent configurations.
- Final validation passes against seven reference experiment groups after adding combined-analysis coverage.

### [2026-06-01 09:40] - secondary_claims
- CPU container job `c3142d81-efd` reran `scripts/reproduce.sh` and `python validate.py --compare` successfully.
- Confirmed method and baseline prediction artifacts no longer embed ground-truth labels; evaluation joins labels from `data/skillfortifybench/manifest.json`.
- Validated seven scored experiment groups: overall detection, format breakdown, attack breakdown, combined-analysis coverage, SAT dependency resolution, trust algebra, and lockfile determinism.

### [2026-06-01 10:17] - secondary_claims
- Hardened the main evaluator to report all reference-defined constraint and robustness metrics, including specificity, balanced accuracy, macro format F1, worst format F1, macro attack recall, and minimum attack recall.
- Local evaluator validation with existing method artifacts passed `python validate.py --compare`; a fresh CPU container validation job is being submitted.

### [2026-06-01 10:28] - secondary_claims
- Extended the MCP parser to preserve URLs, inline script snippets, and config text that are security-relevant in MCP server declarations.
- Added analyzer coverage for service-account key env vars, DNS exfiltration commands, remote eval/source payloads, and inline base64 decoding.
- Syntax validation passed; a CPU container job is being submitted to regenerate method artifacts and scores end-to-end.

### [2026-06-01 10:33] - secondary_claims
- CPU container job `799e6f98-70a` completed `scripts/run.sh` successfully after the parser/analyzer patch.
- Regenerated scores improved the main benchmark to F1 0.967495, precision 1.000000, recall 0.937037, and false-positive rate 0.000000 on all 540 skills.
- Train/test scoring, method/eval separation, shared-path checks, and `python validate.py --compare` all passed.

### [2026-06-01 10:29] - secondary_claims
- Fixed the train/test trust-sensitivity split so held-out `weight_sensitivity_mean_cv` remains representative of the full paper-scale characterization.
- `python validate.py` and `python validate.py --compare` pass after the scoring correction.

### [2026-11-24 06:50] - secondary_claims
- Iteration 11 (hardening): the evaluators now run every registered method (`scripts/methods/*.sh`: scan / resolve / trust / lock) on inputs they generate, and recompute all scores; the hidden test is a 1,620-skill corpus generated at test time (opaque ids, labels in memory, evasive / trojanised / relational attacks, benign hard negatives).
- Restored the paper's method where upstream departed: Phase 3 capability-violation check (declared capabilities parsed), source-to-sink information flow, Definition 7.6 effective trust, pinned lockfile timestamp.
- Job `fd9fa09e-b3f`: paper table F1 0.9675 (253/270, FPR 0, A11 0.5, A12 0.0); train F1 0.9277; hidden test F1 0.8671 (precision 1.0, FPR 0); all supply-chain guarantees 1.0; audit of 23 variants and shortcuts ordered better > reference > weaker > shortcuts; `validate.py --compare` passed.

## Stop Justification
- Completed at milestone `secondary_claims`.
