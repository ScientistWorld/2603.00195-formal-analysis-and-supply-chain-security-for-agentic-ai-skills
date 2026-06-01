# Scoring Targets

Primary target: improve malicious-skill detection on SkillFortifyBench while preserving the benign-skill false-positive constraint.

Experiments:

- `detection_benchmark`: maximize F1, precision, recall, and accuracy on all 540 benchmark skills. Keep `false_positive_rate` low; this is the main constraint metric.
- `format_breakdown`: maintain strong performance across Claude Code, MCP, and OpenClaw subsets rather than overfitting one format.
- `attack_type_breakdown`: improve recall for individual attack types. For registry-context attacks such as typosquatting and dependency confusion, future comparable runs may use a fixed external registry/name corpus, but they must not alter the benchmark labels.
- `combined_analysis_coverage`: improve malicious-skill coverage supported by multiple independently reported evidence categories while keeping the one-row-per-skill output contract fixed.
- `sat_resolution`: resolve the fixed 1,000-node dependency graph while preserving capability-bound constraints.
- `trust_algebra`: preserve monotonic positive-evidence behavior, stable weighting, and plausible time decay.
- `lockfile_determinism`: produce identical lock artifacts for equivalent inputs regardless of insertion order.

The minimum useful submission should write `scoring/scores.json` with at least `detection_benchmark.results.<method_name>` from actual predictions.

The paper reports wall-clock timing in its evaluation, but this gym does not score timing because hardware varies across submissions. Use scale, success, violation, and coverage metrics for comparable results.
