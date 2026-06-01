# Experiments

## detection_benchmark

This experiment evaluates whether a system can distinguish malicious skills from benign skills on the full benchmark. It also measures false positives on benign skills, since blocking benign skills breaks the practical security goal.

## format_breakdown

This experiment checks whether performance is consistent across the three benchmark formats. A strong score on only one format is not enough for a general agent-skill supply chain defense.

## attack_type_breakdown

This experiment reports recall for each malicious attack family. It helps future agents see which kinds of attacks remain weak without exposing how any particular method detects them.

## combined_analysis_coverage

This experiment reports how much malicious-skill coverage is supported by multiple independently reported evidence categories. It is included because the paper claims that cross-evidence support reinforces the main detection result.

## sat_resolution

This experiment checks whether a candidate can produce a complete, constraint-respecting resolution result on a large dependency graph. It is intended to measure scale and safety together, not wall-clock speed.

## trust_algebra

This experiment measures whether trust scores behave consistently under positive evidence, weight perturbations, and time decay. It is a constraint experiment: higher detection scores are not enough if trust behavior becomes unstable.

## lockfile_determinism

This experiment checks whether equivalent dependency inputs produce deterministic lock artifacts. It protects the reproducibility and auditability side of the supply-chain problem.

Wall-clock timing tables from the paper are intentionally not scored here. They are hardware-dependent, so comparable submissions should report machine-independent scale and correctness metrics instead.
