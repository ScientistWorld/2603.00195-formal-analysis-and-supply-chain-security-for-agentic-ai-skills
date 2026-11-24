#!/usr/bin/env python3
"""SkillFortify method entry point for the gym's method interface.

The evaluators (eval/train, eval/test) call a registered method as

    bash scripts/methods/<name>.sh scan    <input_dir>  <output.json>
    bash scripts/methods/<name>.sh resolve <input.json> <output.json>
    bash scripts/methods/<name>.sh trust   <input.json> <output.json>
    bash scripts/methods/<name>.sh lock    <input.json> <output_dir>

This file implements those four commands with the paper's machinery:
the three-phase static analyzer (capability inference, pattern catalog with
information-flow analysis, capability-violation check), the SAT-based ADG
resolver (clauses C1-C5, Glucose3), the trust algebra (Definitions 7.3-7.9)
and the deterministic lockfile (Definitions 6.5-6.7).  The paper's v1
analysis is local: it does not consult the registry snapshot or the
organisation policy that the scan input also provides.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
UPSTREAM = HERE / "skillfortify"
for _p in (str(UPSTREAM / "src"), str(UPSTREAM)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

SIGNALS = ("provenance", "behavioral", "community", "historical")


# ---------------------------------------------------------------------------
# scan
# ---------------------------------------------------------------------------


def _parse_skill(path: Path):
    from skillfortify.parsers.claude_skills import ClaudeSkillsParser
    from skillfortify.parsers.mcp_config import McpConfigParser
    from skillfortify.parsers.openclaw import OpenClawParser

    suffix = path.suffix.lower()
    if suffix == ".md":
        skill = ClaudeSkillsParser()._parse_file(path)
        return [skill] if skill is not None else []
    if suffix == ".json":
        return list(McpConfigParser()._parse_config(path))
    if suffix in (".yaml", ".yml"):
        skill = OpenClawParser()._parse_file(path)
        return [skill] if skill is not None else []
    return []


def cmd_scan(input_dir: Path, output: Path, threshold: str = "MEDIUM") -> None:
    from skillfortify.core.analyzer import Severity, StaticAnalyzer

    level = Severity[threshold.upper()]
    analyzer = StaticAnalyzer()
    predictions = []
    for path in sorted((input_dir / "skills").iterdir()):
        if not path.is_file():
            continue
        findings = []
        for skill in _parse_skill(path):
            result = analyzer.analyze(skill)
            for f in result.findings:
                if f.severity >= level:
                    findings.append({
                        "severity": f.severity.name,
                        "finding_type": f.finding_type,
                        "attack_type": getattr(f.attack_type, "name", None),
                        "message": f.message,
                    })
        predictions.append({"skill_id": path.stem, "detected": bool(findings), "findings": findings})
    output.write_text(json.dumps({"method": "skillfortify", "predictions": predictions}, indent=1))


# ---------------------------------------------------------------------------
# resolve / lock
# ---------------------------------------------------------------------------


def _build_graph(instance: dict):
    from skillfortify.core.dependency import (
        AgentDependencyGraph,
        SkillConflict,
        SkillDependency,
        SkillNode,
        VersionConstraint,
    )

    graph = AgentDependencyGraph()
    for node in instance["skills"]:
        graph.add_skill(SkillNode(
            name=node["name"],
            version=node["version"],
            dependencies=[SkillDependency(d["name"], VersionConstraint(d["constraint"])) for d in node.get("dependencies", [])],
            conflicts=[SkillConflict(c["name"], VersionConstraint(c["constraint"])) for c in node.get("conflicts", [])],
            capabilities=set(node.get("capabilities", [])),
        ))
    requirements = {name: VersionConstraint(c) for name, c in sorted(instance.get("requirements", {}).items())}
    allowed = instance.get("allowed_capabilities")
    return graph, requirements, (set(allowed) if allowed is not None else None)


def _resolve(instance: dict):
    from skillfortify.core.dependency import DependencyResolver

    graph, requirements, allowed = _build_graph(instance)
    return graph, DependencyResolver(graph, allowed_capabilities=allowed, requirements=requirements).resolve()


def cmd_resolve(input_path: Path, output: Path) -> None:
    problems = json.loads(input_path.read_text())
    results = []
    for instance in problems["instances"]:
        _, res = _resolve(instance)
        results.append({"id": instance["id"], "satisfiable": bool(res.success),
                        "installed": dict(sorted(res.installed.items())) if res.success else {}})
    output.write_text(json.dumps({"results": results}, indent=1))


def cmd_lock(input_path: Path, output_dir: Path) -> None:
    from skillfortify.core.lockfile import Lockfile, LockedSkill
    from skillfortify.core.lockfile.models import LockfileMetadata

    problems = json.loads(input_path.read_text())
    output_dir.mkdir(parents=True, exist_ok=True)
    generated_at = problems.get("generated_at")
    for config in problems["configs"]:
        graph, res = _resolve(config)
        if not res.success:
            continue
        lock = Lockfile(generated_at=generated_at)
        allowed = config.get("allowed_capabilities")
        lock.metadata = LockfileMetadata(resolution_strategy="sat",
                                         allowed_capabilities=sorted(allowed) if allowed is not None else None)
        for name, version in sorted(res.installed.items()):
            node = graph.get_node(name, version)
            deps = {}
            for dep in node.dependencies:
                if dep.skill_name in res.installed:
                    deps[dep.skill_name] = res.installed[dep.skill_name]
            lock.add_skill(LockedSkill(
                name=name,
                version=version,
                integrity=Lockfile.compute_integrity(config["contents"][f"{name}@{version}"]),
                format=config.get("formats", {}).get(name, "claude"),
                capabilities=sorted(node.capabilities),
                dependencies=deps,
            ))
        lock.metadata.total_skills = lock.skill_count
        (output_dir / f"{config['id']}.lock.json").write_text(lock.to_json())


# ---------------------------------------------------------------------------
# trust
# ---------------------------------------------------------------------------


def _signals(d: dict):
    from skillfortify.core.trust import TrustSignals

    return TrustSignals(**{k: float(d[k]) for k in SIGNALS})


def _weights(d: dict | None):
    from skillfortify.core.trust import TrustWeights

    if not d:
        return TrustWeights()
    return TrustWeights(**{k: float(d[k]) for k in SIGNALS})


def cmd_trust(input_path: Path, output: Path) -> None:
    from skillfortify.core.trust import TrustEngine
    from skillfortify.core.trust.models import TrustScore
    from skillfortify.core.trust.propagation import effective_scores_dag

    queries = json.loads(input_path.read_text())
    out: dict = {"intrinsic": {}, "effective": {}, "decay": {}}
    for q in queries.get("intrinsic", []):
        engine = TrustEngine(weights=_weights(q.get("weights")))
        out["intrinsic"][q["id"]] = engine.compute_intrinsic(_signals(q["signals"]))
    engine = TrustEngine()
    for q in queries.get("effective", []):
        sigs = {n["name"]: _signals(n["signals"]) for n in q["nodes"]}
        edges = [(e[0], e[1]) for e in q["edges"]]
        out["effective"][q["id"]] = effective_scores_dag(engine, sigs, edges)
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    for q in queries.get("decay", []):
        eng = TrustEngine(decay_rate=float(q["decay_rate"]))
        base = TrustScore(skill_name="s", version="1.0.0", intrinsic_score=float(q["score"]),
                          effective_score=float(q["score"]), level=eng.score_to_level(float(q["score"])),
                          signals=_signals({k: 0.0 for k in SIGNALS}))
        decayed = eng.apply_decay(base, now - timedelta(days=float(q["days"])), now)
        out["decay"][q["id"]] = decayed.effective_score
    output.write_text(json.dumps(out, indent=1))


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=["scan", "resolve", "trust", "lock"])
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args(argv)
    if args.command == "scan":
        cmd_scan(args.input, args.output)
    elif args.command == "resolve":
        cmd_resolve(args.input, args.output)
    elif args.command == "trust":
        cmd_trust(args.input, args.output)
    else:
        cmd_lock(args.input, args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
