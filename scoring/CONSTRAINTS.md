# Constraints

Future submissions should use the same generated SkillFortifyBench manifest, labels, and train-free evaluation protocol unless they explicitly add a new experiment with its own name.

Hold fixed:

- The benchmark composition: 540 skills, 270 malicious and 270 benign, three formats with 180 skills each.
- The binary decision threshold for this reproduction: a skill is detected as malicious when the candidate system reports at least one medium-or-higher security finding.
- The output contract: write a predictions JSON file with one row per skill and a boolean `detected` field, then score it through `scripts/evaluate.sh`.
- The false-positive constraint: improvements must not come from flagging benign skills broadly.

Do not improve scores by changing labels, dropping hard examples, using paper-reported scores as outputs, or moving evaluation logic into the method.

## Compliance Checklist

- [ ] Uses the same benchmark manifest and labels for comparable scores.
- [ ] Reports one prediction per benchmark skill.
- [ ] Uses the medium-or-higher finding threshold for the existing experiments.
- [ ] Scores predictions through `scripts/evaluate.sh`.
- [ ] Does not tune by inspecting or modifying ground-truth labels.
