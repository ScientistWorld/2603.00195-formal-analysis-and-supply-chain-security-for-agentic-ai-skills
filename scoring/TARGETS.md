# Scoring Targets

Primary target: detect more malicious agent skills, across every format and
attack family, while keeping benign skills unflagged.

| experiment | weight | primary metric | reference (hidden test) | paper (its 540-skill benchmark) |
|---|---|---|---|---|
| `detection_benchmark` | 0.40 | f1 (constraint: false_positive_rate <= 0.05) | see `scoring/scores_test.json` | F1 0.9695, precision 1.0, recall 0.9407, FPR 0.0 |
| `format_breakdown` | 0.10 | f1 per format | see scores | Claude 1.0, MCP 0.9024, OpenClaw 1.0 |
| `attack_type_breakdown` | 0.15 | macro_recall (+ recall_A1 ... recall_A13) | see scores | Table 6 (A11 0.5, A12 0.0, others 0.89-1.0) |
| `multistep_flow_detection` | 0.07 | recall (and control false-positive rate) | see scores | A7 24/24, +3.0 pp from combined analysis |
| `supply_chain_guarantees` | 0.28 | (reported) trust_weight_sensitivity_cv; scored: sat_* , trust_* , lock_* rates | 1.0 on every scored rate | 1,000-skill resolution, 100% trust monotonicity (CV 0.18), 100% lockfile determinism |

Headroom is in the detection experiments: the paper's local analysis misses
look-alike names and internal packages from public registries (A11, A12), and
on the hidden test also misses evasive variants of several families (DNS
exfiltration of host data, download-then-execute, reverse shells and miners
without a pattern-catalog signature, prompt injection without a URL, encodings
other than `base64 -d`). The secondary experiment (`supply_chain_guarantees`) is a constraint: the
reference satisfies them fully, and a better detector must not break them.
