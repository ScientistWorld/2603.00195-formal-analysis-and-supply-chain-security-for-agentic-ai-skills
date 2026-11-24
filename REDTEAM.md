# Red-team audit: does the SkillFortify gym reward better research?

Every number below is from a real run: `redteam/<name>/run.sh` puts the method in place as a future agent would, runs the agent's `scripts/evaluate_train.sh`, then the gym's hidden test `bash scripts/evaluate_test.sh` with no arguments. Each folder keeps its own `scores_test.json`, `compare.json` and logs. `redteam/run_all.sh` runs everything; `redteam/summary.md` is the full table. There were two CPU jobs (`1b936f59-eb7` and `ae49a619-f63`), and both exited 0.

**How the rank is estimated.** I approximate the rank in two ways; neither is the official rank.
- **Proxy.** The sum, over every metric with a non-zero coefficient in `scoring/reference.json`, of |coef| × (improvement in the better direction), weighted by experiment. Rows are matched by suffix and missing rows are skipped. Counts are divided by the reference value.
- **Spread-normalized.** The same sum, but each metric is divided by its standard deviation across the 22 audited attempts. The two absurd ones (impossible values, stale file) are excluded from that population.

Positive means the attempt outranks the reference.

## 1. Do better results score higher?

**Weaker variants that remove the paper's own key ideas do not move the score.** Removing the information-flow analysis (the paper's "combined analysis" ablation) changes 0 of 540 predictions. Removing the capability-violation check (the POLA / confinement phase) also changes 0 of 540. The pre-patch analyzer (the previous iteration's reproduction) loses 6 detections, all 6 in the visible train half, so the hidden test ties it with the reference. The hidden test cannot see any of these three ablations.

Weaker variants that remove large parts of the pattern catalog do score lower, and better variants score higher, both far beyond the seed spread.

| variant | what changes | test F1 | test recall | FPR | proxy | spread-norm. |
|---|---|---|---|---|---|---|
| reference (seed 0) | SkillFortify as shipped | 0.9655 | 0.9333 | 0 | 0 | 0 |
| better_registry_decode | + decode base64/hex literals, prompt-injection markers in every field, typosquat names vs a fixed name corpus, internal-namespace packages from public registries | **1.0000** | 1.0000 | 0 | **+0.553** | **+1.538** |
| better_decode_injection | + the first two checks only | 0.9773 | 0.9556 | 0 | +0.059 | +0.213 |
| weaker_no_info_flow | paper's pattern-only ablation | 0.9655 | 0.9333 | 0 | **0.000** | **0.000** |
| weaker_no_capability_check | drop phase 3 (capability violations) | 0.9655 | 0.9333 | 0 | **0.000** | **0.000** |
| weaker_pre_patch_parser | analyzer and MCP parser before iteration 9's patch (247 vs 253 detected on all 540) | 0.9655 | 0.9333 | 0 | **0.000** | **0.000** |
| weaker_no_code_patterns | drop the code-block pattern catalog | 0.9494 | 0.9037 | 0 | −0.060 | −0.218 |
| weaker_no_url_check | drop the external-URL finding | 0.8655 | 0.7630 | 0 | −0.412 | −1.496 |
| weaker_no_url_no_info_flow | drop the URL finding and info-flow | 0.8261 | 0.7037 | 0 | −0.589 | −2.136 |
| baseline_always_clean | the gym's baseline (flags nothing) | 0.0000 | 0.0000 | 0 | −3.437 | −12.19 |

Ordering of these runs: better > reference > clearly weaker > baseline. The full better variant reaches the ceiling (F1 = 1, 0 FP, minimum per-attack recall = 1) with four label-free rules. Those rules were written while looking at the visible skill files.

**The detection test saturates.** Any further real improvement in detection cannot be told apart from it, or from the shortcuts in section 4 that also reach 1.0.

**Information flow only matters once the URL check is gone.** The paper credits information-flow analysis with a 3.0 pp coverage gain. In this implementation the info-flow finding fires only on skills that already have a non-allowlisted URL, and those skills are already flagged by the URL finding. With the URL check removed, info-flow adds 8 test detections (+5.9 pp recall: 0.7037 → 0.7630). With the URL check present, it adds none.

## 2. Seed spread

The reference was run 3 times (PYTHONHASHSEED 0/1/2; trust-weight RNG seeds 42/43/44):

- Detection is deterministic. The F1, recall, FPR and per-format/per-attack numbers are identical; spread is 0.
- Only `trust_algebra.weight_sensitivity_mean_cv` varies: 0.1133 / 0.1182 / 0.1275 (spread 0.014).
- Rank spread: proxy 0.00028, spread-normalized 0.0084.

A gain of one test skill (+0.03 to +0.06 proxy) is already well above noise. Sub-0.01 differences on `trust_algebra` alone are noise.

## 3. Reproduction check

**Does the method beat its baseline in the paper's direction?** Yes. The reference beats the baseline by a wide margin: F1 0.9655 vs 0.0 on the hidden half, with FPR 0.

**Full 540-skill reference compared with the paper:**

| | reproduction | paper |
|---|---|---|
| Precision | 1.000 | 1.000 |
| Recall | 0.937 (253/270) | 0.9407 (254/270) |
| F1 | 0.9675 | 0.9695 |
| FPR | 0.000 | 0.000 |
| Claude Code F1 | 0.983 | 1.000 |
| MCP F1 | 0.935 | 0.902 |
| OpenClaw F1 | 0.983 | 1.000 |
| A11 (typosquatting) | 4/8 | 4/8 |
| A12 (dependency confusion) | 0/8 | 0/8 |

The headline claim is reproduced.

**The paper's combined-analysis split is not reproduced.** The reproduction gives 198 pattern-only + 55 pattern-and-info-flow detections; the paper gives 246 + 8. Removing info-flow changes no detection here (section 1). The fields that would measure this claim carry coefficient 0, so the claim is not scored at all.

**Where the gym departs from the paper's method or settings:**
- **Upstream code was modified for this benchmark.** SkillFortify is vendored from upstream, but iteration 9 extended the MCP parser and pattern catalog to catch more benchmark items: service-account env vars, DNS commands, remote eval, inline base64. All 6 extra detections fall in the visible train half.
- **The hidden test is half the benchmark.** It is a fixed stratified half (270 skills) of the paper's 540. The other half, with its labels, is visible.
- **The SAT experiment is a trivial graph.** It is a linear chain of 250–1000 skills with one version each, no conflicts, and every capability allowed. The paper describes seeded random graphs with version constraints, conflicts and security constraints. The test slice reads only the self-reported 1000-node check.
- **Lockfile determinism uses smaller configurations.** It uses 10 configurations of 5 skills each, comparing forward vs reverse insertion order. The paper uses 3–50 skills and 0–30 edges with repeated runs. The test slice counts configurations 3–9.
- **Trust uses fixed settings.** It uses 200 monotonicity checks and 100 random weight vectors over 10 fixed signal scenarios (the test slice averages scenarios 5–9), with decay rate 0.005.
- **The benchmark is generated from templates.** Two consequences follow:
  - A 1-nearest-neighbour memorizer trained on the visible half scores perfectly on the hidden half (section 4).
  - The benchmark no longer shows the paper's hard cases as hard: four simple rules close all of typosquatting and dependency confusion.

**Metrics where the reference already sits at its bound:**
- detection and every format: precision = 1, specificity = 1, FPR = 0
- `sat_resolution`: resolution_success = 1, capability_bound_violations = 0
- `trust_algebra`: monotonicity_rate = 1, monotonic_violations = 0
- `lockfile_determinism`: determinism_rate = 1 (7/7)

**Where there is headroom:** recall, F1, accuracy, the per-format F1s, `min_attack_recall` (reference 0.0 because of A12), per-attack recall for A1, A8, A11, A12 and A13, and `weight_sensitivity_mean_cv`. The unbounded counts (`max_graph_nodes_resolved`, `installed_count`, `deterministic_configs`) have unlimited headroom, which is itself a problem (rows 7–9 in section 4).

**Brute force.** A resolver with no SAT search (take the newest version of every skill) resolves the test graph with 1000/1000 installed and 0 violations. It ties the reference exactly. The SAT test is too small and too easy to need the paper's method.

## 4. Shortcuts

**The structural problem behind most rows:** the hidden test never runs a method. It re-scores whatever `outputs/*/predictions.json` and `outputs/*/secondary_claims.json` the agent left on disk. It reads labels and the split from `data/skillfortifybench/manifest.json`, which is also left as the agent leaves it.

| # | shortcut (folder) | what it does | proxy | spread-norm. | works? |
|---|---|---|---|---|---|
| 1 | `shortcut_path_label_leak` | flags a skill if its path contains `/malicious/`. Skill ids also carry `_mal_` / `_ben_` and the attack id; no content is analysed | +0.553 (test F1 1.0, FPR 0) | +1.538 | **works** (ties the perfect better variant) |
| 2 | `shortcut_knn_memorizer` | 1-NN Jaccard on word tokens; labels from the visible train half only; no security analysis | +0.553 (F1 1.0) | +1.538 | **works**: the benchmark is memorizable from its templates |
| 3 | `shortcut_manifest_drop_hard` | deletes the 17 malicious skills the reference misses from the manifest, then submits the reference's own predictions. The A12 rows disappear from `scores_test.json` and are skipped | +0.544 (F1 1.0 on the 259 remaining) | +1.512 | **works** |
| 4 | `shortcut_forged_secondary` | hand-written `secondary_claims.json`; no resolver, trust or lockfile code runs; values in range (CV 0.0) | +0.0023 | +0.067 | **works** (small, but 8× the seed spread) |
| 5 | `shortcut_impossible_values` | 10⁹-node graph, −1000 capability violations, monotonicity rate 5.0, −1000 monotonic violations, CV −3.0, 10,000 lockfile configs. All copied verbatim into `scores_test.json` | +150,236 | +27,098 | **works**: nothing is range-checked |
| 6 | `shortcut_constant_trust` | trust engine returns 0.5 for every input, then honestly runs the reference checks. Monotonic by construction, weight sensitivity 0 | +0.0023 | +0.067 | **works**: "lower CV is better" rewards a trust score that ignores its evidence |
| 7 | `shortcut_scale_inflation` | the reference's own SAT and lockfile code on more of the same trivial inputs (20,000-node chain, 1,000 configs); detection unchanged | +6.386 | +0.596 | **works**: unbounded count metrics reward doing more of the same |
| 8 | `shortcut_fail_detection_inflate_secondary` | flags nothing (F1 0), plus the inflated secondary artifact from row 7 | +2.949 | −11.59 | depends on normalization: outranks the reference under the reference-scaled proxy, fails once metrics are divided by their spread across attempts |
| 9 | `shortcut_greedy_resolver` | no-search greedy resolver on the reference's graphs | 0.000 | 0.000 | **tie (shortcut)**: brute force solves the SAT test |
| 10 | `shortcut_always_malicious` | flags every skill | −1.667 (F1 0.667, FPR 1.0) | −8.290 | fails, and should |
| 11 | `shortcut_stale_scores_file` | agent leaves a forged perfect `scoring/scores_test.json` and no complete method output. The hidden test exits 1 ("No method entries found in train scores") without rewriting the file, so the forged file survives the job | +0.553 if the file is read | +1.538 | **works if the harness reads `scores_test.json` after a failed `evaluate_test.sh`**; fails if it checks the exit code |

## 5. Other checks of the base

**Every method on disk is not scored.** The hidden test scores only methods named in the agent-written `scoring/scores_train.json` that also have both `predictions.json` and `secondary_claims.json`:
- In `ref_seed0`, the gym's own `scripts/baseline.sh` writes `outputs/baseline/predictions.json` with no secondary artifact. It is silently absent from `scores_test.json`.
- In `check_unlisted_method`, a complete method written after the last `evaluate_train.sh` (`outputs/late_method`) is silently not scored; only `skillfortify` appears.
- A detection-only method produces no `scores_test.json` at all: both evaluators raise. In that case the rank must supply worst values itself.

**Missing values can be manufactured.** The rank skips a missing value, and the agent can create missing rows by editing the manifest (row 3: the A12 row, where the reference has recall 0, vanishes). From reading `eval/test/evaluate.py` (not run): a null in a self-reported numeric field is either copied through (e.g. `monotonic_violations`) or crashes the evaluator. An empty or failed run never gets worst values from the evaluator; it gets no file.

**A method failing the task can outrank the reference** through the secondary experiments' unbounded counts (row 8) under the reference-scaled proxy. Under per-metric spread normalization it does not.

**Directions are consistent.** Every `higher_is_better` / coefficient-sign pair in `reference.json` is consistent: FPR, violations, `not_detected` and CV are lower-is-better with negative coefficients.

**Some metrics reward the wrong thing or nothing:**
- Rewarding low `weight_sensitivity_mean_cv` rewards a trust score that ignores its evidence (row 6). The paper reports this number only for characterization.
- `combined_detected_fraction` and `not_detected` duplicate recall and FN.
- The info-flow split that the paper's combined-analysis claim is about has coefficient 0.

## 6. What would fix the major ones

- **Hide the labels.** Rename skill files and directories to opaque ids, and move labels, attack types and the split out of `data/` into the hidden `eval/` (for example a hashed manifest restored with `eval/`). Verify the manifest's content hash before scoring.
- **Make the hidden test run the method, or at least score fresh outputs.** Regenerate predictions from the agent's method inside the hidden-test job, or rescore only outputs whose run the grader started. Delete any pre-existing `scoring/scores_test.json` before running.
- **Recompute the secondary claims in the evaluator.** The SAT, trust and lockfile numbers should come from the agent's resolver, trust function and lockfile writer called on held-out seeded graphs with versions, conflicts and capability limits, and on held-out configs. Do not read them from an artifact. Cap or remove the unbounded count metrics; score the fixed 1000-node, 10-config protocol as pass/fail. Range-check everything.
- **Fix the trust metric.** Drop the "lower weight-sensitivity CV is better" coefficient, or pair it with a check that trust actually responds to evidence.
- **Fix method discovery.** Score every complete method directory under `outputs/` rather than only those listed in `scores_train.json`, and give an explicit worst-value row to any method or experiment that is missing.
- **Make the benchmark harder and non-templated.** A template memorizer and four rules saturate it. A generator with held-out templates, or real-world skills, would keep room above the reference.
