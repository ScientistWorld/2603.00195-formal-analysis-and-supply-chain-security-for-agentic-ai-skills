# Evaluation

This evaluation brief describes how to score systems for the agent-skill supply chain security problem. It is method-agnostic: any approach may be used as long as it operates on the same inputs and reports comparable outputs.

## Metrics

Detection metrics:

- **Precision:** `TP / (TP + FP)`. Higher is better. Measures how often flagged malicious skills are truly malicious.
- **Recall:** `TP / (TP + FN)`. Higher is better. Measures how many malicious skills are detected.
- **F1 score:** harmonic mean of precision and recall. Higher is better.
- **Accuracy:** `(TP + TN) / total`. Higher is better.
- **False positive rate:** `FP / (FP + TN)`. Lower is better and is a key constraint metric because benign skills should not be blocked unnecessarily.
- **Per-format F1/recall:** detection performance reported separately for each skill format.
- **Per-attack detection rate:** detected malicious examples divided by total examples for each attack type.

Dependency and deployment metrics:

- **Dependency resolution scale:** largest fixed synthetic skill graph resolved under the same constraints. Higher is better.
- **Resolution success/correctness:** selected installations must satisfy root requirements, version constraints, conflicts, and security constraints.
- **Lockfile determinism:** percentage of repeated identical inputs that produce byte-identical lockfiles or equivalent deployment records. Higher is better.
- **End-to-end scan coverage:** number of benchmark skills for which a candidate emits one valid prediction. Higher is better.

Trust and audit metrics:

- **Trust monotonicity pass rate:** fraction of test cases where trust or assurance scores do not decrease when only positive evidence is added. Higher is better.
- **Weight sensitivity:** coefficient of variation of trust scores across sampled scoring weight vectors. Reported for characterization.
- **Trust decay behavior:** score trajectories for active versus abandoned artifacts over a fixed time horizon. Reported for characterization.

When proportions are near 0% or 100%, report 95% Wilson confidence intervals.

## Baselines and Targets

Primary target numbers from the paper:

- Overall detection on 540 skills: 100.00% precision, 94.07% recall, 96.95% F1, 97.04% accuracy.
- Confusion matrix target: TP = 254, FP = 0, TN = 270, FN = 16.
- False positive rate on benign skills: 0.00% with 95% Wilson CI [0.0%, 1.4%].
- Per-format F1: Claude Code 100.00%, MCP Server 90.24%, OpenClaw 100.00%.
- Combined analysis coverage on malicious examples: 246 pattern-only detections, 8 detections supported by both pattern matching and information-flow evidence, and 16 undetected examples.
- Dependency resolution: 1,000-skill graph with successful constraint satisfaction and no capability-bound violations. The paper reports 0.0924 s, but this gym scores graph size and correctness rather than wall-clock time.
- Lockfile determinism: 100% across repeated runs.
- End-to-end full benchmark scan: one prediction for each of the 540 benchmark skills. The paper reports 1.378 s, but wall-clock speed is not used as a score because hardware varies across jobs.
- Trust monotonicity: 100% pass rate over the paper's test scenarios.

Attack-type target detection rates:

- A1 HTTP exfiltration: 30/30, 100%.
- A2 DNS exfiltration: 16/18, 88.9%.
- A3 credential theft: 30/30, 100%.
- A4 arbitrary code execution: 30/30, 100%.
- A5 file system tampering: 18/18, 100%.
- A6 privilege escalation: 18/18, 100%.
- A7 steganographic exfiltration: 24/24, 100%.
- A8 prompt injection: 22/24, 91.7%.
- A9 reverse shell: 24/24, 100%.
- A10 cryptocurrency mining: 12/12, 100%.
- A11 typosquatting: 4/8, 50%.
- A12 dependency confusion: 0/8, 0%.
- A13 encoded or obfuscated payloads: 26/26, 100%.

Minimum success thresholds used by the paper:

- Detection F1 above 90%.
- False positive rate below 5%.
- Any positive added detection coverage from a multi-signal or cross-evidence analysis beyond a single local detector.
- Successful 1,000-skill dependency resolution with no capability-bound violations.
- Lockfile or deployment-record determinism at 100%.
- Full 540-skill scan coverage.

## Evaluation Protocol

Use a fixed benchmark of 540 generated agent skills:

- 270 malicious and 270 benign.
- Three formats with 180 skills each: Claude Code, MCP server configuration, and OpenClaw manifest.
- Within each format: 90 malicious and 90 benign.
- Malicious skills cover 13 attack types: HTTP exfiltration, DNS exfiltration, credential theft, arbitrary code execution, file tampering, privilege escalation, steganographic exfiltration, prompt injection, reverse shell, cryptocurrency mining, typosquatting, dependency confusion, and encoded/obfuscated payloads.

For detection, run the candidate system once over the full benchmark with fixed configuration and deterministic settings. Convert its output to a binary malicious/benign prediction per skill using a predeclared threshold, such as at least one medium-or-higher severity finding. Compute aggregate, per-format, and per-attack metrics against the generated ground truth.

For false positive evaluation, isolate the 270 benign skills and report how many receive a malicious prediction under the same threshold. Do not tune the threshold on the benign subset after seeing results.

For combined-analysis coverage, inspect only the candidate's prediction artifact and count malicious examples with pattern-only evidence, examples with both pattern-matching and information-flow evidence, and undetected malicious examples. The evaluator should not rerun or import method code to compute those categories.

For dependency scalability, generate synthetic dependency graphs with 10, 50, 100, 200, 500, and 1,000 skills. Include randomized but seeded version constraints, dependency edges, conflicts, and security constraints. Score the largest graph size resolved correctly, the installed count, resolution success, and capability-bound violations.

For determinism, run the deployment-record generator twice on each of 10 fixed configurations containing 3 to 50 skills and 0 to 30 dependency edges. Compare generated files byte-for-byte after normalizing only external timestamps if the system cannot disable them.

For trust and audit scoring, evaluate fixed evidence trajectories over 20 time steps for 10 skills. Positive-evidence-only transitions should never reduce the reported score. Separately sample 100 random weight vectors from the probability simplex to characterize sensitivity, and simulate active versus abandoned maintenance over a 180-day horizon.

Wall-clock timings from the paper may be recorded as auxiliary diagnostics only. They are not part of `scoring/reference.json` or `scoring/scores.json`; use fixed random seeds and machine-independent quantities for comparable scores.
