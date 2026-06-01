# Reproduction Milestones

**Current: core_claim_plus**

## Progress Log

### [2026-06-01 09:02] - none
- Read the paper and identified SkillFortify as the actual method to reproduce: static capability inference, dangerous-pattern detection, capability violation checks, SkillFortifyBench evaluation, dependency/trust/lockfile components.
- Cloned and vendored the upstream SkillFortify implementation under `method/skillfortify`.
- Added wrappers for generating SkillFortifyBench, running the analyzer, writing normalized predictions, and evaluating those predictions independently.
- Prepared a CPU smoke job to verify the method and scoring pipeline inside the reproducible container.

### [2026-06-01 09:05] - none
- Audited the existing workspace and confirmed the method wrapper calls the real SkillFortify static analyzer rather than a surrogate model.
- Found and fixed a separation issue where the baseline path could call method code to generate labels.
- Moved the benchmark artifacts into tracked `data/skillfortifybench` so evaluation and baselines can use method-agnostic data.
- Verified the reference schema, import separation, and trivial baseline evaluation locally; full SkillFortify scoring still requires the container dependencies and is being submitted as a CPU job.

### [2026-06-01 09:12] - none
- Fixed the container setup failure by removing the editable workspace install from `environment/setup.sh`.
- Replaced it with direct installation of SkillFortify's core runtime dependencies; local method source is imported by `method/run_skillfortify.py` when the workspace is mounted.
- Resubmitting the CPU smoke job to run the full reproduction script.

### [2026-06-01 09:20] - none
- Reviewed successful job `d0f7e497-620`; it validated the container and baseline, but SkillFortify emitted zero predictions due to benchmark discovery mismatch.
- Fixed `method/run_skillfortify.py` to parse each SkillFortifyBench manifest entry with the appropriate upstream parser before running the analyzer.
- Hardened `eval/score_skillfortify.py` so empty prediction artifacts fail instead of producing misleading zero-row scores.

### [2026-06-01 09:26] - none
- Reviewed failed job `0af99751-e0b`; the wrapper parsed 360/540 skills, so the fix partially worked but still skipped a full benchmark format.
- Removed remaining directory-layout assumptions by parsing each manifest file directly with the upstream format-specific parser.
- Added per-format mismatch diagnostics before resubmitting.

### [2026-06-01 09:32] - core_claim_plus
- Job `78ea36c9-f91` completed successfully and analyzed all 540 SkillFortifyBench entries.
- Reproduced the core detection claim with precision 1.000, recall 0.914815, F1 0.955513, accuracy 0.957407, and false-positive rate 0.000.
- Reproduced additional breakdowns by format and attack family; MCP format exactly matches the paper's reported F1 0.902439, and all measured false-positive rates remain zero.

## Stop Justification
- Completed at milestone `core_claim_plus`.
