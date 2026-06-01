#!/usr/bin/env python3
"""Run secondary SkillFortify claims from the paper.

This script exercises the paper's implemented ADG/SAT resolver, trust algebra,
and deterministic lockfile machinery. It writes raw artifacts only; evaluation
code in eval/ converts these artifacts into scores.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import statistics
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path


WORKSPACE = Path("/home/user")
UPSTREAM = WORKSPACE / "method" / "skillfortify"
SRC = UPSTREAM / "src"
TIMESTAMP_RE = re.compile(r'"generated_at":\s*"[^"]+"')


def _ensure_import_path() -> None:
    for path in (str(SRC), str(UPSTREAM)):
        if path not in sys.path:
            sys.path.insert(0, path)


def _strip_timestamp(text: str) -> str:
    return TIMESTAMP_RE.sub('"generated_at": "STRIPPED"', text)


def _resolve_chain(graph_nodes: int) -> dict:
    from skillfortify.core.dependency import (
        AgentDependencyGraph,
        DependencyResolver,
        SkillDependency,
        SkillNode,
        VersionConstraint,
    )

    graph = AgentDependencyGraph()
    for idx in range(graph_nodes):
        deps = []
        if idx > 0:
            deps.append(SkillDependency(f"skill-{idx - 1:04d}", VersionConstraint(">=1.0.0")))
        graph.add_skill(
            SkillNode(
                name=f"skill-{idx:04d}",
                version="1.0.0",
                dependencies=deps,
                capabilities={"network:READ"} if idx % 5 == 0 else {"filesystem:READ"},
            )
        )

    allowed = {"network:READ", "filesystem:READ"}
    resolution = DependencyResolver(
        graph,
        allowed_capabilities=allowed,
        requirements={f"skill-{graph_nodes - 1:04d}": VersionConstraint("*")},
    ).resolve()
    capability_violations = 0
    if resolution.success:
        for name, version in resolution.installed.items():
            node = graph.get_node(name, version)
            if node is None or not node.capabilities.issubset(allowed):
                capability_violations += 1

    return {
        "graph_nodes": graph.node_count,
        "resolution_success": bool(resolution.success),
        "installed_count": len(resolution.installed),
        "capability_bound_violations": capability_violations,
        "conflicts": resolution.conflicts,
    }


def _run_sat_resolution() -> dict:
    scale_checks = [_resolve_chain(graph_nodes) for graph_nodes in (250, 500, 750, 1000)]
    return {
        **scale_checks[-1],
        "scale_checks": scale_checks,
    }


def _run_trust_checks() -> dict:
    from skillfortify.core.trust import TrustEngine, TrustSignals, TrustWeights

    rng = random.Random(42)
    engine = TrustEngine(decay_rate=0.005)
    monotonic_checks = 0
    monotonic_violations = 0

    for skill_idx in range(10):
        signals = TrustSignals(
            provenance=0.05 + 0.02 * skill_idx,
            behavioral=0.20 + 0.01 * skill_idx,
            community=0.10,
            historical=0.25,
        )
        previous = engine.compute_intrinsic(signals)
        for step in range(20):
            monotonic_checks += 1
            delta_name = ("provenance", "behavioral", "community", "historical")[step % 4]
            signals = engine.update_with_evidence(signals, {delta_name: 0.015})
            current = engine.compute_intrinsic(signals)
            if current + 1e-12 < previous:
                monotonic_violations += 1
            previous = current

    scenarios = [
        TrustSignals(0.90, 0.95, 0.85, 0.90),
        TrustSignals(0.70, 0.95, 0.20, 0.80),
        TrustSignals(0.25, 0.90, 0.15, 0.70),
        TrustSignals(0.85, 0.35, 0.70, 0.60),
        TrustSignals(0.40, 0.45, 0.30, 0.50),
        TrustSignals(0.95, 0.80, 0.95, 0.95),
        TrustSignals(0.10, 0.85, 0.05, 0.30),
        TrustSignals(0.65, 0.65, 0.65, 0.65),
        TrustSignals(0.55, 0.90, 0.45, 0.55),
        TrustSignals(0.80, 0.40, 0.20, 0.90),
    ]
    per_skill_scores: list[list[float]] = [[] for _ in scenarios]
    for _ in range(100):
        raw = [rng.random() for _ in range(4)]
        total = sum(raw)
        weights = TrustWeights(*(value / total for value in raw))
        weighted = TrustEngine(weights=weights)
        for idx, signals in enumerate(scenarios):
            per_skill_scores[idx].append(weighted.compute_intrinsic(signals))

    cvs = []
    for values in per_skill_scores:
        mean = statistics.mean(values)
        cvs.append(0.0 if mean == 0 else statistics.pstdev(values) / mean)

    base_score = engine.compute_score("abandoned-skill", "1.0.0", TrustSignals(0.85, 0.85, 0.85, 0.85))
    now = datetime(2026, 6, 1, tzinfo=timezone.utc)
    score_90 = engine.apply_decay(base_score, now - timedelta(days=90), now)
    score_180 = engine.apply_decay(base_score, now - timedelta(days=180), now)
    half_life_days = 0.6931471805599453 / engine.decay_rate

    return {
        "monotonic_checks": monotonic_checks,
        "monotonic_violations": monotonic_violations,
        "monotonicity_rate": (monotonic_checks - monotonic_violations) / monotonic_checks,
        "weight_sensitivity_mean_cv": statistics.mean(cvs),
        "weight_sensitivity_min_cv": min(cvs),
        "weight_sensitivity_max_cv": max(cvs),
        "weight_sensitivity_cvs": cvs,
        "decay_rate": engine.decay_rate,
        "decay_half_life_days": half_life_days,
        "decayed_score_90_days": score_90.effective_score,
        "decayed_score_180_days": score_180.effective_score,
    }


def _run_lockfile_checks() -> dict:
    from skillfortify.core.lockfile import Lockfile, LockedSkill

    deterministic = 0
    config_results = []
    for config_idx in range(10):
        skills = [
            LockedSkill(
                name=f"skill-{skill_idx:02d}",
                version=f"1.{config_idx}.{skill_idx}",
                integrity=Lockfile.compute_integrity(f"config-{config_idx}-skill-{skill_idx}"),
                format=("claude", "mcp", "openclaw")[skill_idx % 3],
                capabilities=["network:READ"] if skill_idx % 2 == 0 else ["filesystem:READ"],
                dependencies={f"skill-{skill_idx - 1:02d}": f"1.{config_idx}.{skill_idx - 1}"}
                if skill_idx > 0
                else {},
                trust_score=0.8,
                trust_level="FORMALLY_VERIFIED",
            )
            for skill_idx in range(5)
        ]
        forward = Lockfile()
        reverse = Lockfile()
        for skill in skills:
            forward.add_skill(skill)
        for skill in reversed(skills):
            reverse.add_skill(skill)
        is_deterministic = _strip_timestamp(forward.to_json()) == _strip_timestamp(reverse.to_json())
        if is_deterministic:
            deterministic += 1
        config_results.append(
            {
                "config_idx": config_idx,
                "deterministic": is_deterministic,
                "skill_count": len(skills),
            }
        )

    return {
        "lock_configs": 10,
        "deterministic_configs": deterministic,
        "determinism_rate": deterministic / 10,
        "config_results": config_results,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=WORKSPACE / "outputs" / "skillfortify" / "secondary_claims.json")
    args = parser.parse_args()

    _ensure_import_path()
    payload = {
        "method": "skillfortify",
        "sat_resolution": _run_sat_resolution(),
        "trust_algebra": _run_trust_checks(),
        "lockfile_determinism": _run_lockfile_checks(),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    print(f"Wrote secondary claim artifacts to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
