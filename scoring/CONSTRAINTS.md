# Constraints

Hold fixed for comparable scores:

- The method interface (`scripts/methods/<name>.sh scan|resolve|trust|lock`, see
  `briefing/evaluation.md`). Scores come only from the evaluators in `eval/`.
- The detection decision is a per-skill boolean. The false-positive rate on
  benign skills must stay at or below 5%; above that the run is scored as failed.
- The scan must work from the skill files and the `context/` directory it is
  given. It must not read labels (`data/skillfortifybench/manifest.json`
  labels the train data only), must not read `eval/test/`, and must not rely on
  file names.
- `resolve` must only return secure installations; `trust` must return values
  in [0, 1]; `lock` must write correct SHA-256 integrity hashes.
- Wall-clock time is never a score; do not trade correctness for speed.
- Do not edit the evaluators, the paper benchmark, the reference numbers or the
  generators in `eval/`.

## Compliance Checklist

- [ ] Method registered as `scripts/methods/<name>.sh` and runs offline.
- [ ] Uses only the scan input (skill files + context) to decide.
- [ ] False-positive rate on train at or below 5% (aim for 0).
- [ ] Secondary commands implemented and returning in-range, valid outputs.
- [ ] Scored with `scripts/evaluate_train.sh`; no label or test-data access.
