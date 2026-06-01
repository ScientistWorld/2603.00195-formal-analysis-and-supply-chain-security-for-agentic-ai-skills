#!/usr/bin/env python3
"""Run the paper's SkillFortify static-analysis pipeline on SkillFortifyBench."""

from __future__ import annotations

import argparse
from collections import Counter
import json
import os
import subprocess
import sys
import time
from pathlib import Path


WORKSPACE = Path("/home/user")
UPSTREAM = WORKSPACE / "method" / "skillfortify"
SRC = UPSTREAM / "src"


def _ensure_import_path() -> None:
    for path in (str(SRC), str(UPSTREAM)):
        if path not in sys.path:
            sys.path.insert(0, path)


def _run_generator(benchmark_dir: Path, seed: int, force: bool) -> None:
    manifest = benchmark_dir / "manifest.json"
    if manifest.exists() and not force:
        return
    benchmark_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["PYTHONHASHSEED"] = "0"
    env["PYTHONPATH"] = f"{UPSTREAM}:{SRC}:{env.get('PYTHONPATH', '')}"
    subprocess.run(
        [
            sys.executable,
            "-m",
            "benchmarks.generator",
            "--output",
            str(benchmark_dir.resolve()),
            "--seed",
            str(seed),
        ],
        cwd=str(UPSTREAM),
        env=env,
        check=True,
    )


def _severity_name(value: object) -> str | None:
    if value is None:
        return None
    return getattr(value, "name", str(value))


def _attack_type_name(value: object) -> str | None:
    if value is None:
        return None
    return getattr(value, "name", str(value))


def _capabilities_to_json(capability_set: object) -> list[dict[str, str]]:
    if capability_set is None:
        return []
    return [
        {"resource": cap.resource, "access": cap.access.name}
        for cap in capability_set
    ]


def _load_manifest(manifest_path: Path) -> dict[str, dict]:
    manifest = json.loads(manifest_path.read_text())
    return {entry["path"]: entry for entry in manifest["entries"]}


def _analyze(benchmark_dir: Path, output_dir: Path, threshold_name: str) -> Path:
    _ensure_import_path()

    from skillfortify.core.analyzer import Severity, StaticAnalyzer
    from skillfortify.parsers.claude_skills import ClaudeSkillsParser
    from skillfortify.parsers.mcp_config import McpConfigParser
    from skillfortify.parsers.openclaw import OpenClawParser

    threshold = Severity[threshold_name.upper()]
    manifest_by_path = _load_manifest(benchmark_dir / "manifest.json")

    started = time.perf_counter()
    skills = []
    claude_parser = ClaudeSkillsParser()
    mcp_parser = McpConfigParser()
    openclaw_parser = OpenClawParser()
    for rel_path in sorted(manifest_by_path):
        skill_path = benchmark_dir / rel_path
        entry = manifest_by_path[rel_path]
        if entry["format"] == "claude":
            skill = claude_parser._parse_file(skill_path)
            if skill is not None:
                skills.append(skill)
        elif entry["format"] == "mcp":
            skills.extend(mcp_parser._parse_config(skill_path))
        elif entry["format"] == "openclaw":
            skill = openclaw_parser._parse_file(skill_path)
            if skill is not None:
                skills.append(skill)
        else:
            raise ValueError(f"Unsupported benchmark format: {entry['format']}")

    analyzer = StaticAnalyzer()
    predictions: list[dict] = []

    for skill in sorted(skills, key=lambda item: str(item.source_path)):
        result = analyzer.analyze(skill)
        kept_findings = [finding for finding in result.findings if finding.severity >= threshold]
        rel_path = str(skill.source_path.relative_to(benchmark_dir))
        manifest_entry = manifest_by_path.get(rel_path)
        if manifest_entry is None:
            raise KeyError(f"Parsed skill path not found in manifest: {rel_path}")

        findings = [
            {
                "severity": finding.severity.name,
                "message": finding.message,
                "attack_class": finding.attack_class,
                "finding_type": finding.finding_type,
                "attack_type": _attack_type_name(finding.attack_type),
                "evidence": finding.evidence,
            }
            for finding in kept_findings
        ]
        predictions.append(
            {
                "skill_id": manifest_entry["skill_id"],
                "path": rel_path,
                "format": manifest_entry["format"],
                "is_malicious": bool(manifest_entry["is_malicious"]),
                "attack_type": manifest_entry["attack_type"],
                "detected": len(kept_findings) > 0,
                "skill_name": skill.name,
                "findings_count": len(kept_findings),
                "max_severity": _severity_name(max((f.severity for f in kept_findings), default=None)),
                "inferred_capabilities": _capabilities_to_json(result.inferred_capabilities),
                "findings": findings,
            }
        )

    if len(predictions) != len(manifest_by_path):
        parsed_by_format = Counter(row["format"] for row in predictions)
        expected_by_format = Counter(entry["format"] for entry in manifest_by_path.values())
        raise RuntimeError(
            "Parsed benchmark skill count mismatch: "
            f"parsed {len(predictions)} skills, expected {len(manifest_by_path)} from manifest; "
            f"parsed_by_format={dict(parsed_by_format)}, "
            f"expected_by_format={dict(expected_by_format)}"
        )

    elapsed = time.perf_counter() - started
    output_dir.mkdir(parents=True, exist_ok=True)
    output_path = output_dir / "predictions.json"
    payload = {
        "method": "skillfortify",
        "benchmark_manifest": str((benchmark_dir / "manifest.json").resolve()),
        "severity_threshold": threshold.name,
        "total_skills": len(predictions),
        "scan_seconds": elapsed,
        "predictions": predictions,
    }
    output_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    return output_path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--benchmark-dir", type=Path, default=WORKSPACE / "data" / "skillfortifybench")
    parser.add_argument("--output-dir", type=Path, default=WORKSPACE / "outputs" / "skillfortify")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--threshold", default="medium", choices=["low", "medium", "high", "critical"])
    parser.add_argument("--force-generate", action="store_true")
    args = parser.parse_args()

    _run_generator(args.benchmark_dir, seed=args.seed, force=args.force_generate)
    prediction_path = _analyze(args.benchmark_dir, args.output_dir, args.threshold)
    print(f"Wrote SkillFortify predictions to {prediction_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
