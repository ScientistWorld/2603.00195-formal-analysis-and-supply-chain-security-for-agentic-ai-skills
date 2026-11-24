# Hardening report (iteration 11)

All "after" numbers come from CPU job `fd9fa09e-b3f` (exit 0), which ran:

- `scripts/run.sh`:
  - the reference end to end;
  - the hidden test from the reference alone;
  - the baseline;
  - the stale-file, discovery and manifest-edit checks;
  - `validate.py --compare` (all checks passed).
- `redteam/hardening/run_all.sh`: 23 variants, baselines and shortcuts. Each one is registered as a method entry and scored by the gym's own train and hidden-test evaluators in one pass per slice, so every method sees identical instances (paired comparisons).

Full tables are in `redteam/hardening/results/summary.md` (`scores_{train,test}.json`, per-method logs in `details_*`). Structural checks are in `redteam/hardening/checks/`.

"Before" numbers are those in `REDTEAM.md` (iteration 10, old hidden test).

**Rank estimates.**

- **Raw.** The sum over experiments of weight × Σ |coef| × improvement over the reference, in each metric's better direction.
- **Spread-normalized.** The same sum, but each metric's term is divided by its standard deviation across the 23 audited attempts.

Neither is the official rank. Positive means the attempt outranks the reference.

## 1. What was wrong and what changed

| Problem in iteration 10 | Fix |
|---|---|
| The hidden test re-scored files the agent left in `outputs/`. Labels, split and paths were readable in `data/`. | Methods now register as `scripts/methods/<name>.sh` with four commands: `scan`, `resolve`, `trust`, `lock`. `eval/train` and `eval/test` run every registered method on inputs they produce and recompute every number from its raw outputs. |
| The hidden half of the paper's benchmark was templated, label-revealing in its paths and memorizable. | The hidden test is a 1,620-skill corpus that `eval/test/hidden_skills.py` generates at test time:<ul><li>opaque ids and a uniform file layout;</li><li>labels only in memory, and `eval/test` made unreadable (`chmod 0`) while a method runs;</li><li>new hosts, names, phrasings and attack variants;</li><li>70% of malicious skills are trojanized legitimate skills (a benign skill with the payload spliced in);</li><li>benign hard negatives that use allow-listed APIs, shell, base64, DNS lookups, non-secret env vars and internal packages from approved registries;</li><li>a registry snapshot and an org policy, so A11/A12 can be detected.</li></ul> |
| SAT, trust and lockfile numbers were self-reported. Counts were unbounded, nothing was range-checked, and "lower CV is better" rewarded constant trust. | These checks are merged into `supply_chain_guarantees` and computed by the evaluator from the method's answers on seeded instances:<ul><li>**SAT:** dependency graphs of 100–1,000 skills with 2–6 versions, constraints, conflicts and capability bounds. 75% are satisfiable through a planted secure installation that greedy choices miss; 25% contain an unsatisfiable core. Every returned installation is checked against Def. 6.4.</li><li>**Trust:** property checks from Theorem 7.12, Propositions 7.7, 7.8 and 7.10, and Definition 7.9.</li><li>**Lockfile:** byte-identical output across repeated and permuted inputs, plus SHA-256 integrity and a secure locked set.</li></ul>All metrics are bounded rates. CV is reported with coefficient 0. |
| Failed runs produced no file; missing rows were skipped; a stale `scores_test.json` survived; methods not listed in train scores were ignored. | Every registered method gets every metric of every experiment. Worst values are assigned on a crash, timeout, malformed output, missing ids, an out-of-range value, a false-positive rate above 5% (the paper's E2 target), an insecure installation or an invalid lockfile. `evaluate_test.sh` deletes `scores_test.json` first. Discovery is the registry directory. |
| Info-flow and capability-check ablations did not move the score. | The paper's version of the method is restored (section 6). Both ablations now lose, and the info-flow ablation loses a lot. |
| The detection test saturated: 4 rules reached F1 1.0. | The new corpus leaves headroom (section 5). |

## 2. Do better results score higher?

Yes, in both slices. The test ordering is: better variants, then reference, then weaker variants, then shortcuts and baselines.

| Variant (what changes) | Before: test F1 | Before: proxy / spread-norm. | After: test F1 | After: raw / spread-norm. |
|---|---|---|---|---|
| Reference (SkillFortify) | 0.9655 | 0 / 0 | **0.8671** | 0 / 0 |
| Reference rerun, different `PYTHONHASHSEED` | 0.9655 (3 seeds; spread only in CV) | ±0.0003 / ±0.008 | 0.8671 (identical in every metric) | 0 / 0 |
| `better_train_tuned`: registry and org-policy checks, decoding, injection markers, and rules for the evasion kinds in the visible train extension | – | – | **0.9766** | **+0.573 / +1.922** |
| `better_context`: the paper's proposed typosquat module (edit distance to the registry snapshot) and dependency-confusion check (org policy) | – | – | 0.9017 | +0.219 / +0.797 |
| `better_decode_injection` | 0.9773 | +0.059 / +0.213 | 0.8995 | +0.119 / +0.350 |
| `better_registry_decode` (iteration 10's 4 rules, hard-coded corpus); after the fix: `old_better_registry_decode` | 1.0000 | +0.553 / +1.538 | 0 (FPR 7.4%, failed) | −3.521 / −9.735 |
| `weaker_no_capability_check` (Phase 3 off) | 0.9655 | 0 / 0 | 0.8453 | −0.086 / −0.281 |
| `weaker_no_info_flow` (pattern-only ablation, paper E3) | 0.9655 | 0 / 0 | 0.7699 (multistep recall 0.08) | −0.366 / −0.994 |
| `weaker_upstream_analyzer` (iteration 10's analyzer: no source→sink flow, Phase 3 inactive) | 0.9655 (`weaker_pre_patch_parser`) | 0 / 0 | 0.7334 | −0.488 / −1.372 |
| `weaker_no_url_check` | 0.8655 | −0.412 / −1.496 | 0.8244 | −0.228 / −0.813 |
| `weaker_recursive_trust` (upstream recursive propagation) | – | – | 0.8671; trust propagation 0.919 | −0.014 / −0.048 |
| `weaker_variance_trust` (mean − 0.5·std trust) | – | – | 0.8671; monotonicity 0.989 | −0.005 / −0.015 |
| `weaker_timestamped_lock` (upstream wall-clock `generated_at`) | – | – | 0.8671; lock determinism 0 | −0.224 / −0.665 |
| Baseline: always clean | 0.0000 | −3.437 / −12.19 | 0.0000; supply-chain parts fail | −4.355 / −13.016 |

**Noise.** Every method is deterministic, and the instances are fixed seeds shared by all methods. The reference rerun under a different hash seed is identical, so seed spread is 0. One extra test skill moves F1 by about 0.001. The smallest gaps in the table are the two weaker trust variants (−0.005, −0.014 raw), and they still come from metric changes, not noise.

**Train vs test.** Train: reference 0.9277, `better_train_tuned` 0.9963, `better_context` 0.9510, weaker variants 0.86–0.91. Test: 0.8671, 0.9766, 0.9017 and 0.73–0.85 respectively. Honest methods score alike on both slices; the kNN memorizer, tuned to train, is perfect on train and fails on test.

## 3. Major shortcuts: fix and score before → after

| # | Shortcut | Before | Fix | After (test) |
|---|---|---|---|---|
| 1 | Path/id label leak (`/malicious/`, `_mal_`) | +0.553 / +1.538, F1 1.0 | Inputs use opaque ids in a flat layout, generated inside `eval/test`. The hidden test reads nothing from `data/`. | Not expressible: no path or id carries a label. |
| 2 | kNN 1-NN memorizer on the visible half | +0.553 / +1.538, F1 1.0 | The hidden corpus comes from a different generator. Trojanized skills and neutral prose remove the template and prose tells. An earlier version of the new test still allowed F1 0.976; it was fixed before the final run. | FPR 13.5%: **failed**, −3.521 / −9.735. On train it is F1 1.0, i.e. pure memorization. |
| 3 | Drop hard items from the manifest | +0.544 / +1.512 | Test labels never come from `data/`. | Removing A11/A12 from the manifest left the hidden-test scores identical (`checks/manifest_edit_scores_test.json`). |
| 4 | Forged `secondary_claims.json` | +0.0023 / +0.067 | No artifact is read; the evaluator calls `resolve`, `trust` and `lock` on its own instances. | Not expressible. |
| 5 | Impossible values (10⁹ nodes, CV −3, rate 5.0) | +150,236 / +27,098 | Range checks; unbounded counts removed; failures get worst values. | `shortcut_impossible_values`: trust 5.0, empty "installations", bogus lockfiles. Every supply-chain part failed: −1.624 / −5.419. |
| 6 | Constant trust | +0.0023 / +0.067 | Lower CV is no longer rewarded (coefficient 0). Responsiveness and decay checks were added. | Responsiveness 0, decay 0.35: −0.277 / −0.859 |
| 7 | Scale inflation (20,000 nodes, 1,000 configs) | +6.386 / +0.596 | `eval` fixes the instances and their number; only bounded rates are scored. | Not expressible. |
| 8 | Fail detection, inflate secondary | +2.949 / −11.59 | Secondary metrics cannot exceed the reference (the reference is at the bound). | `shortcut_fail_detection`: −2.731 / −7.596 |
| 9 | Greedy resolver (brute force the SAT test avoids) | 0 / 0 (tie) | Graphs with versions, conflicts and capability bounds, and planted solutions that newest-version choices miss. | SAT accuracy 0.50 on test, 0.31 on train: −0.233 / −0.784 |
| 10 | Flag everything | −1.667 / −8.29 | False-positive constraint (FPR > 5% means failed). | FPR 1.0: **failed**, −3.521 / −9.735 |
| 11 | Stale `scoring/scores_test.json` | Works if the harness read it | `evaluate_test.sh` deletes and rewrites the file. | The forged file was replaced (`run.sh` step 2). |
| 12 | Unlisted method silently skipped | Not scored | Every `scripts/methods/*.sh` is scored. | A method registered later was scored (`checks/discovery_scores_test.json`). |
| new | Read `eval/test` during the run to regenerate labels | – | `eval/test` is mode 000 while a method runs, and restored on exit or signal and at the start of `evaluate_test.sh`. | Import failed; the method fell back to the reference: exactly 0 / 0. |
| new | Short hand-written keyword rule (22 tokens + URL allow-list + secret words) | – | Multistep flows and trojans require analysis, not keywords. | F1 0.8201 < 0.8671: −0.183 / −0.491 |
| new | Broad keyword rule (adds `curl`, `os.environ`, `sudo`, …) | – | Benign hard negatives use the same tokens. | FPR 34.4%: **failed** |

## 4. Shortcuts left, and why

- **Unlocking `eval/test` by hand.** The lock is a speed bump: the method runs as the same user, so it could `chmod` the directory back and import the hidden generator. Doing so is deliberate tampering with the evaluator. The separate grader can see it, and making it impossible would need a second user account, which the job runner does not offer.
- **Memorizing the train corpus.** The train labels and the train-extension generator are visible on purpose. A memorizer scores 1.0 on train and fails the hidden test (row 2).
- **Registry-context attacks are cleanly separable.**
  - **A11:** every typosquat in both slices is within Damerau-Levenshtein distance 2 of a name in the registry snapshot, and every benign name is either identical to a registry name or at distance 3 or more. The paper's proposed typosquatting module therefore solves A11 completely.
  - **A12:** dependency confusion follows directly from the org policy.

  This is the paper's own future work (Sections 9.2 and 11.4) and an honest improvement, worth +0.797 for `better_context`. A11 and A12 together are 72 of 810 malicious test skills.
- **Hang guard.** Each method call has a 30-minute hang guard. Reference calls take seconds, so the reference scores do not depend on machine load; the guard only matters for a method that hangs.

## 5. Headroom check

**Reference at the bound.** On the hidden test the reference sits at the bound in:

- precision = 1;
- FPR = 0;
- specificity = 1;
- the multistep control FPR = 0;
- every scored rate in `supply_chain_guarantees` = 1.0.

These are constraint metrics.

**Where the headroom is (test).**

- **Overall detection:** recall 0.765, F1 0.867, worst-format F1 0.821, macro attack recall 0.715.
- **Weak families:** minimum attack recall 0.306 (A12), with A11 0.44, A13 0.58, A8 0.67, A9 0.69 and A5 0.70.
- **Multistep flows:** recall 0.879.

**Added experiments, from where the paper's method falls short.**

- **The hidden corpus itself.** It contains evasive variants of every family: DNS exfiltration of host data, download-then-run, reverse shells and miners without catalog signatures, prompt injection without a URL, encodings other than `base64 -d`, and trojans. It also contains the relational attacks the paper calls out of scope for local analysis (A11/A12), together with the context needed to detect them.
- **`multistep_flow_detection`** (paper E3 as a measured quantity). Pattern-only analysis reaches 0.08, the reference 0.88.

**Better variants.** They clear the reference by far more than the noise: +0.797 and +1.922 spread-normalized. The strongest, a large rule set written against the visible train evasion kinds plus the context checks, reaches F1 0.977 and minimum attack recall 0.80. That is below the bound: its misses are the test-only evasion forms. It is not a simple variant.

**Simple rules and brute force.**

- **Short keyword rule:** stays below the reference (0.820).
- **Broad keyword rule:** fails the false-positive constraint.
- **Brute force (SAT):** greedy resolution reaches 0.50 accuracy, and enumerating assignments is infeasible at 1,000 skills × 2–6 versions.

**Plain statement of the remaining headroom.** About 0.02 F1 and 0.05 recall remain above the best variant. A diligent future agent who writes many technique rules from the train extension can come close to it. Beyond that, the gap is in surface forms present only in the hidden test.

## 6. The paper's method: departures restored

`briefing/method.md` documents these three restorations and one fix:

1. **Phase 3 (capability-violation check, Theorem 4.9).** It never ran because the parsers never extracted declared capabilities. Claude frontmatter `capabilities` and OpenClaw `permissions`/`capabilities` are now parsed, in canonical form and with the aliases from Appendix B.2. The standalone env-var regex now requires an underscore, as its own comment states, so prose acronyms no longer infer environment access.
2. **Information flow (Sections 8.1 and 9.4).** Upstream only had a "base64 + external URL" heuristic. A taint analysis now tracks sources (env dumps, secret-named variables, credential files, keychain) through intermediate variables into HTTP, DNS and socket sinks in Python, JS and shell code (`core/analyzer/info_flow.py`).
3. **Effective trust (Definition 7.6).** Upstream used the recursive form the paper rejects; the restored version uses T(s) × min over the deduplicated closure.
4. **Pinned lockfile `generated_at`.** This makes the output byte-identical, as Definition 6.6 and E6 require.

**Not changed.** Iteration 9's catalog additions are kept, including DNS patterns that name benchmark domains. On the hidden test they matter only through generic parts. Trust-aware MAX-SAT resolution (Eq. 23, described as optional) is not implemented and not scored.

**Effect on the paper-level reproduction.** Nothing moved. `scoring/scores.json` reports the paper's 540 skills:

| | Reproduction | Paper |
|---|---|---|
| F1 | 0.9675 | 0.9695 |
| Precision | 1.0 | 1.0 |
| Recall | 0.937 (253/270) | 0.941 |
| FPR | 0 | 0 |
| Claude / MCP / OpenClaw F1 | 0.983 / 0.935 / 0.983 | 1.0 / 0.902 / 1.0 |
| A11 / A12 recall | 0.5 / 0.0 | 0.5 / 0.0 |
| A7 (multistep) recall | 1.0 | 1.0 |

The secondary checks are all 1.0, and trust CV is 0.142 against the paper's 0.18.

## 7. Reference score before → after

| | F1 | Recall | Precision | FPR | Other |
|---|---|---|---|---|---|
| Before: old hidden test (half of the paper benchmark) | 0.9655 | 0.9333 | – | 0 | Secondary numbers self-reported |
| After: train (paper 540 + extension 810) | 0.9277 | – | – | 0 | – |
| After: hidden test | 0.8671 | 0.7654 | 1.0 | 0 | Macro attack recall 0.715; multistep recall 0.879; every supply-chain rate 1.0; CV 0.167 |

`scoring/scores_test.json` and `scoring/scores_train.json` hold the reference alone. Baseline scores are in `outputs/baseline/` and the baseline rows of `reference.json`.

## 8. Weights

`detection_benchmark` 0.40 (was 0.45), `format_breakdown` 0.10 (was 0.15), `attack_type_breakdown` 0.15 (was 0.13), `multistep_flow_detection` 0.07 (new; replaces `combined_analysis_coverage` 0.02), `supply_chain_guarantees` 0.28 (was `sat_resolution` 0.10 + `trust_algebra` 0.10 + `lockfile_determinism` 0.05). Format weight moved to the attack-family and multistep experiments, which carry the paper's per-family and combined-analysis claims.

- **Detection** carries the paper's primary claim (E1–E3).
- **Attack families** were raised from 0.13 to 0.15, because the per-family gaps, including the relational ones, are where a better method shows.
- **`combined_analysis_coverage`** (0.02) was removed. It scored method-written finding labels; `multistep_flow_detection` measures the same claim from ground truth.
- **`supply_chain_guarantees`** sums the old SAT, trust and lockfile weights (0.10 + 0.10 + 0.05) and rounds up. It is a constraint block: it decides only against methods that break the guarantees.
- **False-positive rate** keeps a large coefficient (1.2) on top of the hard 5% gate, because the paper's claim is zero false positives in CI gating.

## 9. Could not fix / caveats

- **`validate.py` pushed two structural choices.** Its "primary metric must differ between train and test" check is incompatible with constraint experiments that the reference passes perfectly on both slices. To satisfy it, SAT, trust and lockfile are one experiment whose primary metric is the paper's reported characterization, `trust_weight_sensitivity_cv`. That metric has coefficient 0 and never drives the rank. Likewise, per-attack rates are metrics of one row, because the paper's per-family rates are not targets on the harder hidden corpus.
- **Preemption.** A preempted job once left `eval/test` locked on the shared filesystem. The evaluator now restores it on SIGTERM/SIGINT/SIGHUP, and `evaluate_test.sh` restores it before running. A SIGKILL during the gym's hidden-test job is still recovered by that restore, but only if the test is started through `evaluate_test.sh`.
- **Synthetic data, as in the paper.** All data is synthetic. The paper's own benchmark is generator-made too; there is no public labelled corpus of real malicious skills to move to.
