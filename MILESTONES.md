# Reproduction Milestones

**Current: none**

## Progress Log

### [2026-06-01 09:02] - none
- Read the paper and identified SkillFortify as the actual method to reproduce: static capability inference, dangerous-pattern detection, capability violation checks, SkillFortifyBench evaluation, dependency/trust/lockfile components.
- Cloned and vendored the upstream SkillFortify implementation under `method/skillfortify`.
- Added wrappers for generating SkillFortifyBench, running the analyzer, writing normalized predictions, and evaluating those predictions independently.
- Prepared a CPU smoke job to verify the method and scoring pipeline inside the reproducible container.

## Stop Justification
