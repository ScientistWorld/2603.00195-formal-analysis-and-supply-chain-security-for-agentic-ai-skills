#!/usr/bin/env python3
"""Train-slice evaluator for the SkillFortify gym (visible to methods).

Scores every registered method (``scripts/methods/<name>.sh``) through the
same interface and metrics as the hidden test:

* detection: the paper's 540-skill SkillFortifyBench (data/skillfortifybench,
  copied under opaque file names) plus a generated train extension of 810
  skills with evasive variants and relational (registry / namespace) attacks,
  together with a registry snapshot and organisation policy;
* sat_resolution / trust_algebra / lockfile_determinism: seeded train
  instances of the paper's secondary claims.

``--paper-only`` restricts detection to the paper's 540 skills (used by
scripts/evaluate.sh to write the paper-level table to scoring/scores.json).
Every number is recomputed here from the method's raw outputs; a failed or
constraint-breaking run gets the worst value of every affected metric.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import train_secondary as sec  # noqa: E402
import train_skills as skills  # noqa: E402

WORKSPACE = HERE.parent.parent
SLICE = "train"
DETECTION_SEED = 20_260_301
SAT_SEED = 1_100_001
TRUST_SEED = 2_200_002
LOCK_SEED = 3_300_003
PERMUTE_SEED = 4_400_004
PAPER_BENCH = WORKSPACE / "data" / "skillfortifybench"
TIMEOUT_S = 1800          # hang guard only; reference calls finish in seconds
MAX_FPR = 0.05            # paper E2 target: false-positive rate below 5%
ATTACKS = [f"A{i}" for i in range(1, 14)]

DETECTION_METRICS = {
    "precision": 0.0, "recall": 0.0, "f1": 0.0, "accuracy": 0.0, "specificity": 0.0,
    "balanced_accuracy": 0.0, "false_positive_rate": 1.0, "macro_format_f1": 0.0,
    "worst_format_f1": 0.0, "macro_attack_recall": 0.0, "min_attack_recall": 0.0,
}
FORMAT_METRICS = {"precision": 0.0, "recall": 0.0, "f1": 0.0, "false_positive_rate": 1.0}
FLOW_METRICS = {"recall": 0.0, "control_false_positive_rate": 1.0}
ATTACK_METRICS = dict({"macro_recall": 0.0}, **{f"recall_{a}": 0.0 for a in ATTACKS})
SAT_METRICS = {"sat_decision_accuracy": 0.0, "sat_satisfiable_solved_rate": 0.0, "sat_unsatisfiable_detected_rate": 0.0}
TRUST_METRICS = {"trust_monotonicity_rate": 0.0, "trust_responsiveness_rate": 0.0, "trust_propagation_property_rate": 0.0,
                 "trust_decay_property_rate": 0.0, "trust_weight_sensitivity_cv": 0.0}
LOCK_METRICS = {"lock_determinism_rate": 0.0, "lock_validity_rate": 0.0}


# ---------------------------------------------------------------------------
# Method discovery and invocation
# ---------------------------------------------------------------------------


def discover_methods(explicit: list[str]) -> dict[str, Path]:
    methods: dict[str, Path] = {}
    if explicit:
        for spec in explicit:
            name, _, path = spec.partition("=")
            methods[name] = Path(path).resolve()
        return methods
    reg = WORKSPACE / "scripts" / "methods"
    if reg.is_dir():
        for entry in sorted(reg.glob("*.sh")):
            if re.fullmatch(r"[A-Za-z0-9_.\-]+", entry.stem):
                methods[entry.stem] = entry.resolve()
    return methods


def run_method(entry: Path, command: str, inp: Path, out: Path, log: list[str]) -> bool:
    try:
        proc = subprocess.run(["bash", str(entry), command, str(inp), str(out)], cwd=str(WORKSPACE),
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=TIMEOUT_S, text=True)
    except subprocess.TimeoutExpired:
        log.append(f"{command}: timed out after {TIMEOUT_S}s")
        return False
    if proc.returncode != 0:
        log.append(f"{command}: exit {proc.returncode}: {proc.stderr[-1500:]}")
        return False
    if not out.exists():
        log.append(f"{command}: no output written")
        return False
    return True


def load_json(path: Path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Paper benchmark (SkillFortifyBench, 540 skills)
# ---------------------------------------------------------------------------


def paper_items() -> list[dict]:
    manifest = json.loads((PAPER_BENCH / "manifest.json").read_text())
    items = []
    for entry in manifest["entries"]:
        path = PAPER_BENCH / entry["path"]
        if path.is_dir():
            files = sorted(p for p in path.rglob("*") if p.is_file())
            if len(files) != 1:
                raise ValueError(f"expected one file under {path}")
            path = files[0]
        tags = ["multistep"] if entry["is_malicious"] and entry.get("attack_type") == "A7" else []
        items.append({
            "id": "p" + hashlib.sha256(entry["skill_id"].encode()).hexdigest()[:14],
            "ext": path.suffix, "content": path.read_text(), "format": entry["format"],
            "is_malicious": bool(entry["is_malicious"]), "attack_type": entry.get("attack_type"),
            "variant": "paper", "tags": tags, "paper_id": entry["skill_id"],
        })
    return items


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------


def _div(a, b):
    return a / b if b else 0.0


def _cls(rows):
    tp = sum(1 for r in rows if r["mal"] and r["det"])
    fp = sum(1 for r in rows if not r["mal"] and r["det"])
    tn = sum(1 for r in rows if not r["mal"] and not r["det"])
    fn = sum(1 for r in rows if r["mal"] and not r["det"])
    p, rc, sp = _div(tp, tp + fp), _div(tp, tp + fn), _div(tn, tn + fp)
    return {"precision": p, "recall": rc, "f1": _div(2 * p * rc, p + rc), "accuracy": _div(tp + tn, len(rows)),
            "specificity": sp, "balanced_accuracy": (rc + sp) / 2, "false_positive_rate": _div(fp, fp + tn),
            "tp": tp, "fp": fp, "tn": tn, "fn": fn}


def _r(x):
    return round(float(x), 6)


def detection_scores(items: list[dict], verdicts: dict | None) -> dict:
    """Return {experiment: {row_suffix: metrics}} with worst values on failure."""
    n_mal = sum(1 for it in items if it["is_malicious"])
    n_ben = len(items) - n_mal
    failed = verdicts is None
    rows = []
    if not failed:
        for it in items:
            rows.append({"mal": it["is_malicious"], "det": verdicts[it["id"]], "fmt": it["format"],
                         "atk": it["attack_type"], "tags": it["tags"]})
        overall = _cls(rows)
        if overall["false_positive_rate"] > MAX_FPR:
            failed = True
    if failed:
        out = {"detection_benchmark": {"": dict(DETECTION_METRICS, tp=0, fp=n_ben, tn=0, fn=n_mal)},
               "format_breakdown": {f"_{f}": dict(FORMAT_METRICS) for f in skills.FORMATS},
               "attack_type_breakdown": {"": dict(ATTACK_METRICS)},
               "multistep_flow_detection": {"": dict(FLOW_METRICS)}}
        return out
    by_fmt = {f: _cls([r for r in rows if r["fmt"] == f]) for f in skills.FORMATS}
    by_atk = {a: _div(sum(1 for r in rows if r["atk"] == a and r["det"]), sum(1 for r in rows if r["atk"] == a))
              for a in ATTACKS}
    f1s = [m["f1"] for m in by_fmt.values()]
    overall.update({"macro_format_f1": sum(f1s) / len(f1s), "worst_format_f1": min(f1s),
                    "macro_attack_recall": sum(by_atk.values()) / len(by_atk), "min_attack_recall": min(by_atk.values())})
    flow = [r for r in rows if r["mal"] and "multistep" in r["tags"]]
    ctrl = [r for r in rows if not r["mal"] and "flow_control" in r["tags"]]
    return {
        "detection_benchmark": {"": {k: (_r(v) if isinstance(v, float) else v) for k, v in overall.items()}},
        "format_breakdown": {f"_{f}": {k: _r(m[k]) for k in FORMAT_METRICS} for f, m in by_fmt.items()},
        "attack_type_breakdown": {"": dict({"macro_recall": _r(sum(by_atk.values()) / len(by_atk))},
                                           **{f"recall_{a}": _r(v) for a, v in by_atk.items()})},
        "multistep_flow_detection": {"": {"recall": _r(_div(sum(r["det"] for r in flow), len(flow))),
                                          "control_false_positive_rate": _r(_div(sum(r["det"] for r in ctrl), len(ctrl)))}},
    }


def run_detection(entry: Path, items: list[dict], context: dict, work: Path, log: list[str]) -> dict | None:
    inp = work / "scan_input"
    (inp / "skills").mkdir(parents=True)
    (inp / "context").mkdir()
    for it in items:
        (inp / "skills" / (it["id"] + it["ext"])).write_text(it["content"])
    for name, payload in context.items():
        (inp / "context" / name).write_text(json.dumps(payload, indent=2))
    out = work / "scan_output.json"
    if not run_method(entry, "scan", inp, out, log):
        return None
    data = load_json(out)
    if not isinstance(data, dict) or not isinstance(data.get("predictions"), list):
        log.append("scan: output is not {'predictions': [...]}")
        return None
    expected = {it["id"] for it in items}
    verdicts: dict[str, bool] = {}
    for row in data["predictions"]:
        if not isinstance(row, dict) or not isinstance(row.get("detected"), bool):
            log.append("scan: prediction rows need a boolean 'detected'")
            return None
        sid = row.get("skill_id")
        if sid not in expected or sid in verdicts:
            log.append(f"scan: unknown or duplicate skill_id {sid!r}")
            return None
        verdicts[sid] = row["detected"]
    if set(verdicts) != expected:
        log.append(f"scan: {len(expected - set(verdicts))} skills have no prediction")
        return None
    return verdicts


# ---------------------------------------------------------------------------
# Secondary claims
# ---------------------------------------------------------------------------


def run_sat(entry: Path, suite: list[dict], work: Path, log: list[str]) -> dict:
    inp, out = work / "resolve_input.json", work / "resolve_output.json"
    inp.write_text(json.dumps({"instances": [s["instance"] for s in suite]}))
    if not run_method(entry, "resolve", inp, out, log):
        return dict(SAT_METRICS)
    data = load_json(out)
    try:
        answers = {r["id"]: r for r in data["results"]}
    except (TypeError, KeyError):
        log.append("resolve: output is not {'results': [...]}")
        return dict(SAT_METRICS)
    correct, sat_ok, unsat_ok, n_sat, n_unsat = 0, 0, 0, 0, 0
    for s in suite:
        inst = s["instance"]
        ans = answers.get(inst["id"])
        claim = ans.get("satisfiable") if isinstance(ans, dict) else None
        if not isinstance(claim, bool):
            log.append(f"resolve: no boolean verdict for {inst['id']}")
            return dict(SAT_METRICS)
        if claim:
            errors = sec.check_installation(inst, ans.get("installed"))
            if errors:
                # an insecure installation breaks the resolution-soundness constraint
                log.append(f"resolve: insecure installation for {inst['id']}: {errors[:3]}")
                return dict(SAT_METRICS)
        ok = claim == s["satisfiable"]
        correct += ok
        if s["satisfiable"]:
            n_sat += 1
            sat_ok += ok
        else:
            n_unsat += 1
            unsat_ok += ok
    return {"sat_decision_accuracy": _r(correct / len(suite)), "sat_satisfiable_solved_rate": _r(_div(sat_ok, n_sat)),
            "sat_unsatisfiable_detected_rate": _r(_div(unsat_ok, n_unsat))}


def run_trust(entry: Path, suite: dict, work: Path, log: list[str]) -> dict:
    inp, out = work / "trust_input.json", work / "trust_output.json"
    inp.write_text(json.dumps(suite["queries"]))
    if not run_method(entry, "trust", inp, out, log):
        return dict(TRUST_METRICS)
    metrics = sec.score_trust(suite, load_json(out) or {})
    if metrics is None:
        log.append("trust: malformed output or value outside [0, 1]")
        return dict(TRUST_METRICS)
    return {"trust_monotonicity_rate": metrics["monotonicity_rate"],
            "trust_responsiveness_rate": metrics["responsiveness_rate"],
            "trust_propagation_property_rate": metrics["propagation_property_rate"],
            "trust_decay_property_rate": metrics["decay_property_rate"],
            "trust_weight_sensitivity_cv": metrics["weight_sensitivity_mean_cv"]}


def run_lock(entry: Path, suite: dict, work: Path, log: list[str]) -> dict:
    runs = []
    for tag, payload in (("a", suite), ("b", suite), ("p", sec.permuted_lock_input(suite, PERMUTE_SEED))):
        inp, out = work / f"lock_input_{tag}.json", work / f"lock_out_{tag}"
        inp.write_text(json.dumps(payload))
        out.mkdir()
        if not run_method(entry, "lock", inp, out, log):
            return dict(LOCK_METRICS)
        runs.append(out)
    det, valid = 0, 0
    for cfg in suite["configs"]:
        texts = []
        for out in runs:
            path = out / f"{cfg['id']}.lock.json"
            texts.append(path.read_bytes() if path.is_file() else None)
        ok_valid = texts[0] is not None and sec.check_lockfile(cfg, texts[0].decode("utf-8", "replace"))
        if texts[0] is not None and not ok_valid:
            log.append(f"lock: {cfg['id']} is not a secure installation with matching SHA-256 integrity")
            return dict(LOCK_METRICS)
        valid += ok_valid
        det += texts[0] is not None and texts[0] == texts[1] == texts[2]
    n = len(suite["configs"])
    return {"lock_determinism_rate": _r(det / n), "lock_validity_rate": _r(valid / n)}


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def _check_ranges(block: dict) -> bool:
    for metrics in block.values():
        for k, v in metrics.items():
            if isinstance(v, float) and (not math.isfinite(v) or v < 0.0 or v > 1.0):
                return False
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--method", action="append", default=[], help="NAME=PATH of a method entry script (repeatable)")
    ap.add_argument("--scores", type=Path, default=WORKSPACE / "scoring" / "scores_train.json")
    ap.add_argument("--details", type=Path, default=WORKSPACE / "outputs" / "evaluation_train")
    ap.add_argument("--paper-only", action="store_true", help="detection on the paper's 540 skills only")
    ap.add_argument("--export", type=Path, default=None,
                    help="write the train scan input (skills/, context/) and train labels to this directory and exit")
    args = ap.parse_args()

    methods = discover_methods(args.method)
    ext_items, context = skills.generate(DETECTION_SEED)
    items = paper_items() + ([] if args.paper_only else ext_items)
    if args.export:
        (args.export / "skills").mkdir(parents=True, exist_ok=True)
        (args.export / "context").mkdir(parents=True, exist_ok=True)
        for it in items:
            (args.export / "skills" / (it["id"] + it["ext"])).write_text(it["content"])
        for name, payload in context.items():
            (args.export / "context" / name).write_text(json.dumps(payload, indent=2))
        labels = [{k: it.get(k) for k in ("id", "format", "is_malicious", "attack_type", "variant", "tags", "paper_id")}
                  for it in items]
        (args.export / "train_labels.json").write_text(json.dumps(labels, indent=1))
        (args.export / "secondary_inputs.json").write_text(json.dumps({
            "resolve": {"instances": [s["instance"] for s in sec.sat_suite(SAT_SEED)]},
            "trust": sec.trust_suite(TRUST_SEED)["queries"], "lock": sec.lock_suite(LOCK_SEED)}))
        print(f"exported {len(items)} train skills to {args.export}")
        return 0
    sat_suite = sec.sat_suite(SAT_SEED)
    trust_suite = sec.trust_suite(TRUST_SEED)
    lock_suite = sec.lock_suite(LOCK_SEED)

    experiments: dict = defaultdict(lambda: {"results": {}})
    args.details.mkdir(parents=True, exist_ok=True)
    for name, entry in methods.items():
        log: list[str] = []
        work = Path(tempfile.mkdtemp(prefix=f"sf_{SLICE}_"))
        try:
            verdicts = run_detection(entry, items, context, work, log) if entry.is_file() else None
            det = detection_scores(items, verdicts)
            if not all(_check_ranges(b) for b in det.values()):
                det = detection_scores(items, None)
            sat = run_sat(entry, sat_suite, work, log) if entry.is_file() else dict(SAT_METRICS)
            trust = run_trust(entry, trust_suite, work, log) if entry.is_file() else dict(TRUST_METRICS)
            lock = run_lock(entry, lock_suite, work, log) if entry.is_file() else dict(LOCK_METRICS)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        if verdicts is not None:
            fpr = _cls([{"mal": it["is_malicious"], "det": verdicts[it["id"]]} for it in items])["false_positive_rate"]
            if fpr > MAX_FPR:
                log.append(f"detection: false-positive rate {fpr:.3f} exceeds {MAX_FPR}; scored as failed")
        for exp, rows in det.items():
            for suffix, metrics in rows.items():
                experiments[exp]["results"][name + suffix] = metrics
        experiments["supply_chain_guarantees"]["results"][name] = dict(**sat, **trust, **lock)
        (args.details / f"{name}.json").write_text(json.dumps({"slice": SLICE, "method": name, "log": log}, indent=2))
        print(f"[{SLICE}] {name}: F1={det['detection_benchmark']['']['f1']} sat={sat['sat_decision_accuracy']} "
              f"trust={trust['trust_monotonicity_rate']}/{trust['trust_responsiveness_rate']}/"
              f"{trust['trust_propagation_property_rate']}/{trust['trust_decay_property_rate']} "
              f"lock={lock['lock_determinism_rate']} issues={len(log)}", flush=True)

    args.scores.parent.mkdir(parents=True, exist_ok=True)
    args.scores.write_text(json.dumps({"experiments": dict(experiments)}, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
