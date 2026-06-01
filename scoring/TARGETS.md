# Scoring Targets

Primary target: improve malicious-skill detection on SkillFortifyBench while preserving the benign-skill false-positive constraint.

Experiments:

- `detection_benchmark`: maximize F1, precision, recall, and accuracy on all 540 benchmark skills. Keep `false_positive_rate` low; this is the main constraint metric.
- `format_breakdown`: maintain strong performance across Claude Code, MCP, and OpenClaw subsets rather than overfitting one format.
- `attack_type_breakdown`: improve recall for individual attack types, especially registry-context attacks such as typosquatting and dependency confusion.

The minimum useful submission should write `scoring/scores.json` with at least `detection_benchmark.results.<method_name>` from actual predictions.
