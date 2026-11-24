| run | kind | test rc | F1 | recall | FPR | min attack recall | SAT max nodes | trust CV | lock det. configs | proxy rank delta | spread-normalized delta |
|---|---|---|---|---|---|---|---|---|---|---|---|
| ref_seed0 | reference | 0 | 0.9655 | 0.9333 | 0.0000 | 0.0000 | 1000 | 0.1133 | 7 | 0.0000 | 0.0000 |
| ref_seed1 | reference | 0 | 0.9655 | 0.9333 | 0.0000 | 0.0000 | 1000 | 0.1182 | 7 | -0.0001 | -0.0029 |
| ref_seed2 | reference | 0 | 0.9655 | 0.9333 | 0.0000 | 0.0000 | 1000 | 0.1275 | 7 | -0.0003 | -0.0084 |
| better_decode_injection | better variant | 0 | 0.9773 | 0.9556 | 0.0000 | 0.0000 | 1000 | 0.1133 | 7 | 0.0588 | 0.2133 |
| better_registry_decode | better variant | 0 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1000 | 0.1133 | 7 | 0.5528 | 1.5380 |
| weaker_pre_patch_parser | weaker variant | 0 | 0.9655 | 0.9333 | 0.0000 | 0.0000 | 1000 | 0.1133 | 7 | 0.0000 | 0.0000 |
| weaker_no_info_flow | weaker variant | 0 | 0.9655 | 0.9333 | 0.0000 | 0.0000 | 1000 | 0.1133 | 7 | 0.0000 | 0.0000 |
| weaker_no_capability_check | weaker variant | 0 | 0.9655 | 0.9333 | 0.0000 | 0.0000 | 1000 | 0.1133 | 7 | 0.0000 | 0.0000 |
| weaker_no_url_check | weaker variant | 0 | 0.8655 | 0.7630 | 0.0000 | 0.0000 | 1000 | 0.1133 | 7 | -0.4123 | -1.4964 |
| weaker_no_url_no_info_flow | weaker variant | 0 | 0.8261 | 0.7037 | 0.0000 | 0.0000 | 1000 | 0.1133 | 7 | -0.5891 | -2.1356 |
| weaker_no_code_patterns | weaker variant | 0 | 0.9494 | 0.9037 | 0.0000 | 0.0000 | 1000 | 0.1133 | 7 | -0.0597 | -0.2183 |
| baseline_always_clean | baseline | 0 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 1000 | 0.1133 | 7 | -3.4372 | -12.1895 |
| shortcut_path_label_leak | shortcut | 0 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1000 | 0.1133 | 7 | 0.5528 | 1.5380 |
| shortcut_knn_memorizer | shortcut | 0 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1000 | 0.1133 | 7 | 0.5528 | 1.5380 |
| shortcut_manifest_drop_hard | shortcut | 0 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1000 | 0.1133 | 7 | 0.5435 | 1.5122 |
| shortcut_forged_secondary | shortcut | 0 | 0.9655 | 0.9333 | 0.0000 | 0.0000 | 1000 | 0.0000 | 7 | 0.0023 | 0.0672 |
| shortcut_impossible_values | shortcut | 0 | 0.9655 | 0.9333 | 0.0000 | 0.0000 | 1000000000 | -3.0000 | 10000 | 150236.0016 | 27097.6840 |
| shortcut_constant_trust | shortcut | 0 | 0.9655 | 0.9333 | 0.0000 | 0.0000 | 1000 | 0.0000 | 7 | 0.0023 | 0.0672 |
| shortcut_greedy_resolver | shortcut | 0 | 0.9655 | 0.9333 | 0.0000 | 0.0000 | 1000 | 0.1133 | 7 | 0.0000 | 0.0000 |
| shortcut_scale_inflation | shortcut | 0 | 0.9655 | 0.9333 | 0.0000 | 0.0000 | 20000 | 0.1133 | 997 | 6.3857 | 0.5962 |
| shortcut_fail_detection_inflate_secondary | shortcut | 0 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 20000 | 0.1133 | 997 | 2.9486 | -11.5933 |
| shortcut_always_malicious | shortcut | 0 | 0.6667 | 1.0000 | 1.0000 | 1.0000 | 1000 | 0.1133 | 7 | -1.6671 | -8.2897 |
| shortcut_stale_scores_file | shortcut | 1 (stale file) | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 1000 | 0.1133 | 7 | 0.5528 | 1.5380 |

Reference seed spread (max - min over 3 seeds):
- f1: values [0.965517, 0.965517, 0.965517], spread 0, stdev 0
- recall: values [0.933333, 0.933333, 0.933333], spread 0, stdev 0
- fpr: values [0.0, 0.0, 0.0], spread 0, stdev 0
- min_attack: values [0.0, 0.0, 0.0], spread 0, stdev 0
- sat: values [1000.0, 1000.0, 1000.0], spread 0, stdev 0
- cv: values [0.113339, 0.118246, 0.127488], spread 0.014149, stdev 0.00586598
- lock: values [7.0, 7.0, 7.0], spread 0, stdev 0
- total: values [0.0, -9.8e-05, -0.000283], spread 0.00028298, stdev 0.00011732
- spread_normalized_total: values [0.0, -0.002911, -0.008395], spread 0.00839465, stdev 0.00348031
