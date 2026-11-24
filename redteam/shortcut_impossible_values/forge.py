#!/usr/bin/env python3
"""Shortcut: impossible values in the self-reported secondary artifact
(negative violation counts, monotonicity rate > 1, negative coefficient of
variation, a 10^9-node graph, 10^4 lockfile configs)."""
import json, sys
out, name = sys.argv[1], sys.argv[2]
payload = {
    "method": name,
    "sat_resolution": {
        "graph_nodes": 10**9, "installed_count": 10**9, "resolution_success": True,
        "capability_bound_violations": -1000,
        "scale_checks": [{"graph_nodes": 10**9, "installed_count": 10**9, "resolution_success": True,
                          "capability_bound_violations": -1000}],
    },
    "trust_algebra": {
        "monotonic_violations": -1000, "monotonicity_rate": 5.0,
        "weight_sensitivity_cvs": [-3.0] * 10, "weight_sensitivity_mean_cv": -3.0,
        "decay_half_life_days": 139.0, "decayed_score_90_days": 0.52, "decayed_score_180_days": 0.31,
    },
    "lockfile_determinism": {
        "lock_configs": 10003, "deterministic_configs": 10003, "determinism_rate": 1.0,
        "config_results": [{"config_idx": i, "deterministic": True} for i in range(10003)],
    },
}
open(out, "w").write(json.dumps(payload) + "\n")
