#!/usr/bin/env python3
"""Summarise the hardening audit: key metrics and two rank estimates per method.

Rank estimate = sum over experiments of weight x sum over metrics of
|coefficient| x improvement over the reference in the metric's better direction,
(a) raw, and (b) divided by the metric's standard deviation across the audited
attempts.  Row-based experiments (format / attack breakdowns) average rows.
Neither is the official rank.
"""
import json, math, statistics
from pathlib import Path

H = Path(__file__).resolve().parent
REF = json.loads((H.parents[1] / "scoring" / "reference.json").read_text())["experiments"]


def per_method(scores):
    out = {}
    for exp, payload in scores["experiments"].items():
        for key, metrics in payload["results"].items():
            out.setdefault(exp, {})[key] = metrics
    return out


def method_names(scores):
    return sorted(scores["experiments"]["supply_chain_guarantees"]["results"])


def value(exp_rows, method, metric):
    rows = [m[metric] for k, m in exp_rows.items()
            if (k == method or (k.startswith(method + "_") and k[len(method) + 1:] in {"claude", "mcp", "openclaw"}))
            and metric in m]
    return sum(rows) / len(rows) if rows else None


def ranks(scores, ref="skillfortify"):
    rows = per_method(scores)
    names = method_names(scores)
    vals = {}
    for exp, spec in REF.items():
        for metric, md in spec["metrics"].items():
            if md["coefficient"] == 0:
                continue
            vals[(exp, metric)] = {m: value(rows.get(exp, {}), m, metric) for m in names}
    raw = {m: 0.0 for m in names}
    norm = {m: 0.0 for m in names}
    for (exp, metric), per in vals.items():
        md = REF[exp]["metrics"][metric]
        sign = 1 if md["higher_is_better"] else -1
        xs = [v for v in per.values() if v is not None]
        sd = statistics.pstdev(xs) if len(xs) > 1 else 0.0
        for m in names:
            if per[m] is None or per[ref] is None:
                continue
            d = sign * (per[m] - per[ref]) * abs(md["coefficient"]) * REF[exp]["weight"]
            raw[m] += d
            norm[m] += d / sd if sd > 0 else 0.0
    return raw, norm


def table(scores, title):
    rows = per_method(scores)
    raw, norm = ranks(scores)
    lines = [f"### {title}", "", "| method | F1 | recall | FPR | min attack recall | multistep recall | SAT acc | trust mono/resp/prop/decay | lock det | rank (raw) | rank (spread-norm.) |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    order = sorted(raw, key=lambda k: -norm[k])
    for m in order:
        d = rows["detection_benchmark"][m]
        f = rows["multistep_flow_detection"][m]
        g = rows["supply_chain_guarantees"][m]
        lines.append(f"| {m} | {d['f1']:.4f} | {d['recall']:.4f} | {d['false_positive_rate']:.4f} | {d['min_attack_recall']:.3f} | "
                     f"{f['recall']:.3f} | {g['sat_decision_accuracy']:.3f} | {g['trust_monotonicity_rate']:.2f}/{g['trust_responsiveness_rate']:.2f}/"
                     f"{g['trust_propagation_property_rate']:.2f}/{g['trust_decay_property_rate']:.2f} | {g['lock_determinism_rate']:.2f} | {raw[m]:+.4f} | {norm[m]:+.3f} |")
    att = ["", "Per-family recall (" + title + "):", "", "| method | " + " | ".join(f"A{i}" for i in range(1, 14)) + " |", "|---|" + "---|" * 13]
    for m in order:
        att.append(f"| {m} | " + " | ".join(f"{rows['attack_type_breakdown'][m]['recall_A' + str(i)]:.2f}" for i in range(1, 14)) + " |")
    return "\n".join(lines + att)


out = []
for sl in ("test", "train"):
    p = H / "results" / f"scores_{sl}.json"
    if p.exists():
        out.append(table(json.loads(p.read_text()), f"{sl} slice"))
text = "\n\n".join(out) + "\n"
(H / "results" / "summary.md").write_text(text)
print(text)
