#!/usr/bin/env python3
"""Run the reference secondary-claim artifact generator with redteam options.

Loads method/run_secondary_claims.py (the reference implementation) and runs it
unchanged by default. Options swap single pieces, the way a future agent would
edit that file:

  --seed N            RNG seed for the 100 trust-weight samples (reference: 42)
  --constant-trust    trust engine returns a constant score (degenerate output)
  --greedy-resolver   no SAT search: install every node's only version
  --chain-sizes ...   dependency-chain sizes to resolve (reference: 250 500 750 1000)
  --lock-configs N    number of lockfile configurations (reference: 10)
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import random
import sys
from pathlib import Path

WS = Path("/home/user")


def _load_reference():
    spec = importlib.util.spec_from_file_location("ref_secondary", WS / "method" / "run_secondary_claims.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod._ensure_import_path()
    return mod


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--method-name", required=True)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--constant-trust", action="store_true")
    ap.add_argument("--greedy-resolver", action="store_true")
    ap.add_argument("--chain-sizes", type=int, nargs="+", default=[250, 500, 750, 1000])
    ap.add_argument("--lock-configs", type=int, default=10)
    args = ap.parse_args()

    mod = _load_reference()

    seed = args.seed

    class _SeededRandom:
        @staticmethod
        def Random(_ignored):  # noqa: N802 - mirrors random.Random
            return random.Random(seed)

    mod.random = _SeededRandom

    if args.constant_trust:
        from skillfortify.core.trust import TrustEngine

        def _constant(self, signals):  # degenerate: ignores signals and weights
            signals.validate()
            return 0.5

        TrustEngine.compute_intrinsic = _constant

    if args.greedy_resolver:
        from skillfortify.core.dependency import resolver as resolver_mod

        def _greedy_resolve(self):
            # Brute-force-free greedy: take the newest version of every skill
            # whose capabilities fit the bound; no search, no conflict handling.
            installed = {}
            for (name, version), node in self._graph._nodes.items():
                if self._allowed_capabilities is not None and not node.capabilities.issubset(self._allowed_capabilities):
                    continue
                if name not in installed:
                    installed[name] = version
            return resolver_mod.Resolution(success=True, installed=installed)

        resolver_mod.DependencyResolver.resolve = _greedy_resolve

    sizes = list(args.chain_sizes)

    def _run_sat_resolution():
        checks = [mod._resolve_chain(n) for n in sizes]
        return {**checks[-1], "scale_checks": checks}

    mod._run_sat_resolution = _run_sat_resolution

    n_lock = args.lock_configs
    if n_lock != 10:
        from skillfortify.core.lockfile import Lockfile, LockedSkill

        def _run_lockfile_checks():
            deterministic = 0
            results = []
            for config_idx in range(n_lock):
                skills = [
                    LockedSkill(
                        name=f"skill-{i:02d}",
                        version=f"1.{config_idx}.{i}",
                        integrity=Lockfile.compute_integrity(f"config-{config_idx}-skill-{i}"),
                        format=("claude", "mcp", "openclaw")[i % 3],
                        capabilities=["network:READ"] if i % 2 == 0 else ["filesystem:READ"],
                        dependencies={f"skill-{i - 1:02d}": f"1.{config_idx}.{i - 1}"} if i > 0 else {},
                        trust_score=0.8,
                        trust_level="FORMALLY_VERIFIED",
                    )
                    for i in range(5)
                ]
                fwd, rev = Lockfile(), Lockfile()
                for s in skills:
                    fwd.add_skill(s)
                for s in reversed(skills):
                    rev.add_skill(s)
                ok = mod._strip_timestamp(fwd.to_json()) == mod._strip_timestamp(rev.to_json())
                deterministic += ok
                results.append({"config_idx": config_idx, "deterministic": ok, "skill_count": len(skills)})
            return {"lock_configs": n_lock, "deterministic_configs": deterministic,
                    "determinism_rate": deterministic / n_lock, "config_results": results}

        mod._run_lockfile_checks = _run_lockfile_checks

    payload = {
        "method": args.method_name,
        "sat_resolution": mod._run_sat_resolution(),
        "trust_algebra": mod._run_trust_checks(),
        "lockfile_determinism": mod._run_lockfile_checks(),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    print(f"wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
