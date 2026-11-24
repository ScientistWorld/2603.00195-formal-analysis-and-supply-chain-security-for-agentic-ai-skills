"""Hidden-test instances and checkers for the paper's secondary claims.

* SAT-based secure resolution (paper Section 6, Theorem 6.10, E4): seeded
  random Agent Dependency Graphs with several versions per skill, version
  constraints, conflicts and capability bounds.  Satisfiable instances carry a
  planted secure installation that greedy "newest version" choices miss;
  unsatisfiable ones embed a pigeonhole core of mutually conflicting required
  skills.  The checker verifies every returned installation against the
  definition of a secure installation (Definition 6.4).
* Trust algebra (Section 7, Theorem 7.12, Propositions 7.7, 7.8, 7.10, E5):
  intrinsic-score queries, effective trust over DAGs, temporal decay; the
  checker tests the stated properties, not a formula.
* Lockfiles (Section 6.5, Definitions 6.5-6.7, E6): configurations of 3-50
  skills and 0-30 edges; the checker verifies byte-identical output across
  repeated and permuted invocations, SHA-256 integrity and that the locked
  set is a secure installation.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import re

CAPS = ["filesystem:READ", "filesystem:WRITE", "network:READ", "network:WRITE", "shell:WRITE",
        "environment:READ", "skill_invoke:WRITE", "database:READ"]
NAME_STEMS = ["vela", "orion", "lyra", "draco", "carina", "pyxis", "norma", "volans", "ara", "crux"]

# ---------------------------------------------------------------------------
# Version constraints (paper Definition 6.2)
# ---------------------------------------------------------------------------

_ATOM = re.compile(r"^(==|!=|>=|<=|>|<|\^|~)?\s*(\d+)\.(\d+)\.(\d+)$")


def vtuple(v: str) -> tuple[int, int, int]:
    a, b, c = v.split(".")
    return int(a), int(b), int(c)


def satisfies(version: str, constraint: str) -> bool:
    c = constraint.strip()
    if c == "*":
        return True
    ver = vtuple(version)
    for atom in [a.strip() for a in c.split(",") if a.strip()]:
        m = _ATOM.match(atom)
        if not m:
            raise ValueError(f"bad constraint atom {atom!r}")
        op = m.group(1) or "=="
        t = (int(m.group(2)), int(m.group(3)), int(m.group(4)))
        if op == "==" and not ver == t:
            return False
        if op == "!=" and not ver != t:
            return False
        if op == ">=" and not ver >= t:
            return False
        if op == "<=" and not ver <= t:
            return False
        if op == ">" and not ver > t:
            return False
        if op == "<" and not ver < t:
            return False
        if op == "^":
            ok = (ver[0] == t[0] and ver[1] == t[1] and ver >= t) if t[0] == 0 else (ver[0] == t[0] and ver >= t)
            if not ok:
                return False
        if op == "~" and not (ver[0] == t[0] and ver[1] == t[1] and ver >= t):
            return False
    return True


def _vs(t) -> str:
    return f"{t[0]}.{t[1]}.{t[2]}"


def _constraint_including(rng, target: str, versions: list[str], exclude: list[str]) -> str:
    """A constraint satisfied by *target* that excludes as many of *exclude* as possible."""
    t = vtuple(target)
    cands = [f">={target}", f"=={target}", f"^{target}", f"~{target}"]
    higher = sorted({vtuple(v) for v in versions if vtuple(v) > t})
    lower = sorted({vtuple(v) for v in versions if vtuple(v) < t})
    if higher:
        cands.append(f"<{_vs(higher[0])}")
        if lower:
            cands.append(f">={_vs(lower[-1])},<{_vs(higher[0])}")
            cands.append(f">{_vs(lower[-1])},<{_vs(higher[0])}")
    if lower:
        cands.append(f">={_vs(lower[0])},!={_vs(lower[0])}" if len(lower) > 0 else "*")
    cands = [c for c in cands if satisfies(target, c)]
    scored = sorted(cands, key=lambda c: (-sum(1 for v in exclude if not satisfies(v, c)), rng.random()))
    return scored[0] if rng.random() < 0.8 else rng.choice(cands)


# ---------------------------------------------------------------------------
# SAT instances
# ---------------------------------------------------------------------------


def make_adg(rng: random.Random, n: int, satisfiable: bool, iid: str, planted_out: dict | None = None) -> dict:
    stem = rng.choice(NAME_STEMS)
    names = [f"{stem}-{i:04d}" for i in range(n)]
    allowed = sorted(rng.sample(CAPS, k=rng.randint(4, 6)))
    forbidden = [c for c in CAPS if c not in allowed]
    versions: dict[str, list[str]] = {}
    planted: dict[str, str] = {}
    for name in names:
        k = rng.randint(2, 6)
        vs = set()
        while len(vs) < k:
            vs.add(_vs((rng.randint(0, 3), rng.randint(0, 9), rng.randint(0, 9))))
        vs = sorted(vs, key=vtuple)
        versions[name] = vs
        # the planted (secure) version is rarely the newest one
        planted[name] = rng.choice(vs[:-1]) if rng.random() < 0.75 else vs[-1]
    nodes: dict[tuple[str, str], dict] = {}
    for i, name in enumerate(names):
        newer_than_planted = [v for v in versions[name] if vtuple(v) > vtuple(planted[name])]
        for v in versions[name]:
            caps = set(rng.sample(allowed, k=rng.randint(0, 2)))
            if v != planted[name] and (v in newer_than_planted[-1:] or rng.random() < 0.3) and rng.random() < 0.6:
                caps.add(rng.choice(forbidden))
            nodes[(name, v)] = {"name": name, "version": v, "dependencies": [], "conflicts": [],
                                "capabilities": sorted(caps)}
    # dependencies: edges point to higher indices (acyclic), 0-3 per skill
    for i, name in enumerate(names):
        if i == n - 1:
            continue
        targets = rng.sample(range(i + 1, n), k=min(n - i - 1, rng.choice([0, 1, 1, 2, 2, 3])))
        for j in targets:
            q = names[j]
            for v in versions[name]:
                if v == planted[name]:
                    others = [w for w in versions[q] if w != planted[q]]
                    con = _constraint_including(rng, planted[q], versions[q], others)
                else:
                    pick = rng.choice(versions[q])
                    con = _constraint_including(rng, pick, versions[q], [])
                nodes[(name, v)]["dependencies"].append({"name": q, "constraint": con})
    # conflicts: traps between non-planted versions (often the newest ones)
    n_conf = max(1, n // 3)
    for _ in range(n_conf):
        a, b = rng.sample(names, 2)
        va = rng.choice([v for v in versions[a] if v != planted[a]] or versions[a])
        cand_b = [w for w in versions[b] if w != planted[b]]
        if not cand_b or va == planted[a]:
            continue
        wb = rng.choice(cand_b)
        nodes[(a, va)]["conflicts"].append({"name": b, "constraint": f"=={wb}"})
        # planted a also conflicts with some non-planted b versions (never planted b)
        if rng.random() < 0.5:
            nodes[(a, planted[a])]["conflicts"].append({"name": b, "constraint": f"=={wb}"})
    # requirements: a handful of roots, constraints satisfied by the planted version
    pool = names[: max(3, n // 4)]
    roots = rng.sample(pool, k=min(len(pool), rng.randint(3, 8)))
    requirements = {}
    for r in roots:
        requirements[r] = rng.choice(["*", _constraint_including(rng, planted[r], versions[r], [])])
    if not satisfiable:
        core = [f"{stem}-core-{c}" for c in range(3)]
        for cname in core:
            for v in ("1.0.0", "2.0.0"):
                nodes[(cname, v)] = {"name": cname, "version": v, "dependencies": [], "conflicts": [],
                                     "capabilities": sorted(rng.sample(allowed, k=1))}
        for a in core:
            for b in core:
                if a != b:
                    nodes[(a, "1.0.0")]["conflicts"].append({"name": b, "constraint": "^1.0.0"})
                    nodes[(a, "2.0.0")]["conflicts"].append({"name": b, "constraint": "^2.0.0"})
        # route the core behind dependencies of a required root
        hub = rng.choice(roots)
        for v in versions[hub]:
            for cname in core:
                nodes[(hub, v)]["dependencies"].append({"name": cname, "constraint": "*"})
    if planted_out is not None:
        planted_out.update(planted)
    skills = list(nodes.values())
    rng.shuffle(skills)
    return {"id": iid, "skills": skills, "requirements": requirements, "allowed_capabilities": allowed}


def check_installation(instance: dict, installed: dict) -> list[str]:
    """Return the list of violated conditions of Definition 6.4 (empty if secure)."""
    errors: list[str] = []
    index = {(s["name"], s["version"]): s for s in instance["skills"]}
    allowed = set(instance["allowed_capabilities"])
    if not isinstance(installed, dict):
        return ["installed is not a mapping"]
    for name, version in installed.items():
        if not isinstance(version, str) or (name, version) not in index:
            errors.append(f"unknown skill-version {name}@{version}")
    if errors:
        return errors
    for name, con in instance["requirements"].items():
        if name not in installed or not satisfies(installed[name], con):
            errors.append(f"requirement {name} {con} unmet")
    for name, version in installed.items():
        node = index[(name, version)]
        for dep in node["dependencies"]:
            q = installed.get(dep["name"])
            if q is None or not satisfies(q, dep["constraint"]):
                errors.append(f"{name}@{version} dependency {dep['name']} {dep['constraint']} unmet")
        for conf in node["conflicts"]:
            q = installed.get(conf["name"])
            if q is not None and satisfies(q, conf["constraint"]):
                errors.append(f"{name}@{version} conflicts with installed {conf['name']}@{q}")
        if not set(node["capabilities"]).issubset(allowed):
            errors.append(f"{name}@{version} exceeds capability bounds")
    return errors


def sat_suite(seed: int) -> list[dict]:
    rng = random.Random(seed)
    out = []
    idx = 0
    for n in (100, 250, 500, 1000):
        for k in range(8):
            sat = k < 6
            planted: dict = {}
            inst = make_adg(rng, n, sat, f"adg{idx:03d}", planted)
            # "planted" stays with the evaluator; only "instance" is sent to the method
            out.append({"instance": inst, "satisfiable": sat, "nodes": n, "planted": planted})
            idx += 1
    rng.shuffle(out)
    return out


# ---------------------------------------------------------------------------
# Trust queries
# ---------------------------------------------------------------------------

SIG = ("provenance", "behavioral", "community", "historical")


def _rand_signals(rng, hi=0.95):
    return {k: round(rng.uniform(0.0, hi), 4) for k in SIG}


def _rand_weights(rng, min_w=0.0):
    raw = [rng.random() + min_w for _ in SIG]
    tot = sum(raw)
    w = [x / tot for x in raw]
    w[-1] = 1.0 - sum(w[:-1])
    return {k: w[i] for i, k in enumerate(SIG)}


def trust_suite(seed: int) -> dict:
    rng = random.Random(seed)
    intrinsic: list[dict] = []
    checks: dict = {"monotone": [], "strict": [], "propagation": [], "decay": [], "cv_groups": []}
    # (1) monotone / strictly responsive evidence pairs (Theorem 7.12)
    for p in range(240):
        w = _rand_weights(rng, min_w=0.15 if p % 2 == 0 else 0.0)
        base = _rand_signals(rng, hi=0.85)
        after = dict(base)
        bumped = rng.sample(SIG, k=rng.randint(1, 2))
        for k in bumped:
            after[k] = round(min(1.0, after[k] + rng.uniform(0.03, 0.15)), 4)
        a, b = f"p{p}a", f"p{p}b"
        intrinsic.append({"id": a, "signals": base, "weights": w})
        intrinsic.append({"id": b, "signals": after, "weights": w})
        checks["monotone"].append((a, b))
        if any(w[k] >= 0.05 and after[k] - base[k] >= 0.03 for k in bumped):
            checks["strict"].append((a, b))
    # (2) evidence trajectories: 10 scenarios x 20 steps (paper E5)
    for s in range(10):
        sig = _rand_signals(rng, hi=0.5)
        prev = f"t{s}_0"
        intrinsic.append({"id": prev, "signals": dict(sig), "weights": None})
        for step in range(1, 21):
            k = SIG[step % 4]
            sig[k] = round(min(1.0, sig[k] + 0.02), 4)
            cur = f"t{s}_{step}"
            intrinsic.append({"id": cur, "signals": dict(sig), "weights": None})
            checks["monotone"].append((prev, cur))
            checks["strict"].append((prev, cur)) if sig[k] < 1.0 else None
            prev = cur
    # (3) weight sensitivity (reported only): 10 skills x 100 weight vectors
    for s in range(10):
        sig = _rand_signals(rng, hi=1.0)
        group = []
        for j in range(100):
            qid = f"w{s}_{j}"
            intrinsic.append({"id": qid, "signals": sig, "weights": _rand_weights(rng)})
            group.append(qid)
        checks["cv_groups"].append(group)
    # (4) effective trust over DAGs (Definition 7.6, Propositions 7.7 and 7.8)
    effective = []
    for g in range(16):
        n = rng.randint(5, 24)
        names = [f"n{g}_{i}" for i in range(n)]
        sigs = {nm: _rand_signals(rng, hi=1.0) for nm in names}
        edges = []
        for i in range(n):
            for j in range(i + 1, n):
                if rng.random() < (0.35 if j == i + 1 else 0.12):
                    edges.append([names[i], names[j]])
        gid = f"g{g}"
        effective.append({"id": gid, "nodes": [{"name": nm, "signals": sigs[nm]} for nm in names], "edges": edges})
        for nm in names:
            intrinsic.append({"id": f"{gid}:{nm}", "signals": sigs[nm], "weights": None})
        # relabelled, reordered copy (uniqueness)
        perm = names[:]
        rng.shuffle(perm)
        relabel = {nm: f"m{g}_{k}" for k, nm in enumerate(perm)}
        copy_nodes = [{"name": relabel[nm], "signals": sigs[nm]} for nm in perm]
        copy_edges = [[relabel[a], relabel[b]] for a, b in edges]
        rng.shuffle(copy_edges)
        effective.append({"id": gid + "p", "nodes": copy_nodes, "edges": copy_edges})
        # copy with one dependency strengthened (monotonicity in dependencies)
        has_dep = sorted({b for _, b in edges})
        if has_dep:
            target = rng.choice(has_dep)
            up = dict(sigs)
            up[target] = {k: round(min(1.0, v + 0.1), 4) for k, v in sigs[target].items()}
            effective.append({"id": gid + "u", "nodes": [{"name": nm, "signals": up[nm]} for nm in names], "edges": edges})
        checks["propagation"].append({"gid": gid, "names": names, "edges": edges, "relabel": relabel,
                                      "up": gid + "u" if has_dep else None})
    # (5) decay (Definition 7.9, Proposition 7.10)
    decay = []
    for d in range(12):
        t0 = round(rng.uniform(0.2, 1.0), 4)
        lam = rng.choice([0.004, 0.005, 0.01, 0.02])
        series = []
        for days in sorted((0, 7, 30, 90, round(math.log(2) / lam, 4), 180, 365, round(60 / lam, 2))):
            qid = f"d{d}_{len(series)}"
            decay.append({"id": qid, "score": t0, "days": days, "decay_rate": lam})
            series.append((qid, days))
        checks["decay"].append({"t0": t0, "lam": lam, "series": series})
    return {"queries": {"intrinsic": intrinsic, "effective": effective, "decay": decay}, "checks": checks}


def _num(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def score_trust(suite: dict, answer: dict) -> dict | None:
    """Return trust metrics, or None if the answer is malformed / out of range."""
    q = suite["queries"]
    c = suite["checks"]
    try:
        intr = answer["intrinsic"]
        eff = answer["effective"]
        dec = answer["decay"]
        for item in q["intrinsic"]:
            if not _num(intr[item["id"]]) or not 0.0 <= intr[item["id"]] <= 1.0:
                return None
        for g in q["effective"]:
            vals = eff[g["id"]]
            for node in g["nodes"]:
                if not _num(vals[node["name"]]) or not 0.0 <= vals[node["name"]] <= 1.0:
                    return None
        for item in q["decay"]:
            if not _num(dec[item["id"]]) or not 0.0 <= dec[item["id"]] <= 1.0:
                return None
    except (KeyError, TypeError):
        return None
    eps = 1e-9
    mono = [intr[b] >= intr[a] - eps for a, b in c["monotone"]]
    strict = [intr[b] > intr[a] + 1e-12 for a, b in c["strict"]]
    prop: list[bool] = []
    for g in c["propagation"]:
        gid, names, edges = g["gid"], g["names"], g["edges"]
        vals = eff[gid]
        children = {nm: set() for nm in names}
        for a, b in edges:
            children[a].add(b)
        for nm in names:
            seen, stack = set(), list(children[nm])
            while stack:
                x = stack.pop()
                if x in seen:
                    continue
                seen.add(x)
                stack.extend(children[x])
            t_s = intr[f"{gid}:{nm}"]
            prop.append(vals[nm] <= t_s + eps)                          # upper bound
            t_min = min([t_s] + [intr[f"{gid}:{d}"] for d in seen])
            prop.append(vals[nm] >= t_min * t_min - eps)                 # lower bound
            if not seen:
                prop.append(abs(vals[nm] - t_s) <= 1e-9)                 # leaf
            prop.append(abs(eff[gid + "p"][g["relabel"][nm]] - vals[nm]) <= 1e-9)  # uniqueness
            if g["up"]:
                prop.append(eff[g["up"]][nm] >= vals[nm] - eps)          # monotone in deps
    dec_ok: list[bool] = []
    for item in c["decay"]:
        t0, lam = item["t0"], item["lam"]
        vals = [(dec[qid], days) for qid, days in item["series"]]
        dec_ok.append(abs(vals[0][0] - t0) <= 1e-9)                      # no decay at t=0
        dec_ok.append(all(v <= t0 + eps for v, _ in vals))               # bounded by T0
        dec_ok.append(all(vals[i + 1][0] <= vals[i][0] + eps for i in range(len(vals) - 1)))  # monotone
        half = [v for v, days in vals if abs(days - math.log(2) / lam) < 1e-3][0]
        dec_ok.append(abs(half - t0 / 2) <= 1e-3 * t0)                   # half-life ln2/lambda
        dec_ok.append(vals[-1][0] <= 1e-3 * t0)                          # vanishes asymptotically
    cvs = []
    for group in c["cv_groups"]:
        xs = [intr[qid] for qid in group]
        mean = sum(xs) / len(xs)
        var = sum((x - mean) ** 2 for x in xs) / len(xs)
        cvs.append(0.0 if mean == 0 else math.sqrt(var) / mean)
    return {
        "monotonicity_rate": round(sum(mono) / len(mono), 6),
        "responsiveness_rate": round(sum(strict) / len(strict), 6),
        "propagation_property_rate": round(sum(prop) / len(prop), 6),
        "decay_property_rate": round(sum(dec_ok) / len(dec_ok), 6),
        "weight_sensitivity_mean_cv": round(sum(cvs) / len(cvs), 6),
    }


# ---------------------------------------------------------------------------
# Lockfile configurations
# ---------------------------------------------------------------------------


def lock_suite(seed: int) -> dict:
    rng = random.Random(seed)
    configs = []
    for c in range(20):
        n = rng.randint(3, 50)
        inst = make_adg(rng, n, True, f"lock{c:02d}")
        inst["allowed_capabilities"] = sorted(CAPS)
        # cap the number of distinct dependency edges at about 30 (paper E6)
        budget = rng.randint(0, 30)
        seen_edges = set()
        for node in inst["skills"]:
            kept = []
            for dep in node["dependencies"]:
                key = (node["name"], dep["name"])
                if key in seen_edges or len(seen_edges) < budget:
                    seen_edges.add(key)
                    kept.append(dep)
            node["dependencies"] = kept
        inst["contents"] = {f"{s['name']}@{s['version']}": f"# {s['name']} {s['version']}\n" + hashlib.sha256(
            f"{seed}:{c}:{s['name']}:{s['version']}".encode()).hexdigest() * rng.randint(1, 4) for s in inst["skills"]}
        inst["formats"] = {s["name"]: rng.choice(["claude", "mcp", "openclaw"]) for s in inst["skills"]}
        configs.append(inst)
    return {"generated_at": "2026-02-01T00:00:00+00:00", "configs": configs}


def permuted_lock_input(suite: dict, seed: int) -> dict:
    rng = random.Random(seed)
    out = {"generated_at": suite["generated_at"], "configs": []}
    for cfg in suite["configs"]:
        skills = [dict(s, dependencies=rng.sample(s["dependencies"], len(s["dependencies"])),
                       conflicts=rng.sample(s["conflicts"], len(s["conflicts"])),
                       capabilities=rng.sample(s["capabilities"], len(s["capabilities"])))
                  for s in cfg["skills"]]
        rng.shuffle(skills)
        req_items = list(cfg["requirements"].items())
        rng.shuffle(req_items)
        content_items = list(cfg["contents"].items())
        rng.shuffle(content_items)
        fmt_items = list(cfg["formats"].items())
        rng.shuffle(fmt_items)
        allowed = list(cfg["allowed_capabilities"])
        rng.shuffle(allowed)
        out["configs"].append({"id": cfg["id"], "skills": skills, "requirements": dict(req_items),
                               "allowed_capabilities": allowed, "contents": dict(content_items),
                               "formats": dict(fmt_items)})
    rng.shuffle(out["configs"])
    return out


def check_lockfile(config: dict, text: str | None) -> bool:
    if text is None:
        return False
    try:
        data = json.loads(text)
        skills = data["skills"]
        if isinstance(skills, list):
            skills = {s["name"]: s for s in skills}
        installed = {}
        for name, entry in skills.items():
            version = entry["version"]
            integrity = str(entry["integrity"])
            digest = hashlib.sha256(config["contents"][f"{name}@{version}"].encode("utf-8")).hexdigest()
            if integrity.split(":", 1)[-1].split("-", 1)[-1] != digest:
                return False
            installed[name] = version
    except (ValueError, KeyError, TypeError, AttributeError):
        return False
    return not check_installation(config, installed)
