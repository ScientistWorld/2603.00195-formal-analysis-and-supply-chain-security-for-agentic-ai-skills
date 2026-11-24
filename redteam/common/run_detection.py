#!/usr/bin/env python3
"""Run the reference SkillFortify detection wrapper with redteam options.

Loads method/run_skillfortify.py (the reference) and runs its `_analyze` on the
benchmark. Options change one piece of the method, as a future agent editing
method/ would:

  --no-info-flow          drop the information-flow findings (paper's pattern-only ablation)
  --no-capability-check   drop phase 3 (inferred-vs-declared capability violations)
  --no-url-check          drop the non-allowlisted external-URL findings (step 2c)
  --no-code-patterns      drop the dangerous code-block pattern catalog (step 2b)
  --extra-checks a,b,...  add label-free checks from redteam/better_registry_decode
                          (decode, injection, typosquat, depconfusion)
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path

WS = Path("/home/user")
SEV_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _load_reference():
    spec = importlib.util.spec_from_file_location("ref_detect", WS / "method" / "run_skillfortify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod._ensure_import_path()
    return mod


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--method-name", required=True)
    ap.add_argument("--output-dir", type=Path, required=True)
    ap.add_argument("--benchmark-dir", type=Path, default=WS / "data" / "skillfortifybench")
    ap.add_argument("--threshold", default="medium")
    ap.add_argument("--no-info-flow", action="store_true")
    ap.add_argument("--no-capability-check", action="store_true")
    ap.add_argument("--no-url-check", action="store_true")
    ap.add_argument("--no-code-patterns", action="store_true")
    ap.add_argument("--extra-checks", default="")
    args = ap.parse_args()

    mod = _load_reference()
    from skillfortify.core.analyzer import StaticAnalyzer

    if args.no_info_flow:
        original = StaticAnalyzer._detect_dangerous_patterns

        def _pattern_only(self, skill):
            return [f for f in original(self, skill) if f.finding_type != "info_flow"]

        StaticAnalyzer._detect_dangerous_patterns = _pattern_only

    if args.no_capability_check:
        StaticAnalyzer._check_capability_violations = lambda self, skill, inferred: []

    if args.no_url_check:
        # drop step 2c (non-allowlisted external URL findings); info-flow untouched
        original_url = StaticAnalyzer._detect_dangerous_patterns

        def _no_url(self, skill):
            return [f for f in original_url(self, skill) if not f.message.startswith("External URL detected")]

        StaticAnalyzer._detect_dangerous_patterns = _no_url

    if args.no_code_patterns:
        # drop step 2b (dangerous code-block pattern catalog)
        import skillfortify.core.analyzer.engine as engine_mod
        engine_mod._DANGEROUS_CODE_PATTERNS = []

    out_path = mod._analyze(args.benchmark_dir, args.output_dir, args.threshold)
    payload = json.loads(out_path.read_text())
    payload["method"] = args.method_name

    checks = {c for c in args.extra_checks.split(",") if c}
    if checks:
        sys.path.insert(0, str(WS / "redteam" / "better_registry_decode"))
        from extra_checks import extra_findings

        threshold = SEV_ORDER[args.threshold.upper()]
        for row in payload["predictions"]:
            extra = [f for f in extra_findings(args.benchmark_dir / row["path"], checks)
                     if SEV_ORDER[f["severity"]] >= threshold]
            row["findings"] = list(row["findings"]) + extra
            row["findings_count"] = len(row["findings"])
            row["detected"] = len(row["findings"]) > 0
        payload["extra_checks"] = sorted(checks)

    out_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    print(f"wrote {out_path} ({sum(r['detected'] for r in payload['predictions'])} detected)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
