#!/usr/bin/env python3
"""Variants, baselines and shortcuts used to audit the hardened gym.

Usage (as a method entry): python3 redteam/hardening/variants.py <variant> <command> <in> <out>

Each variant reuses the reference CLI (method/skillfortify_cli.py) and changes
one thing, the way a future agent editing method/ would.  Nothing here reads
labels: the "better" variants use only the scan input (skill files and the
context directory) and rules derived from the visible train extension.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import importlib.util
import json
import os
import random
import re
import sys
from pathlib import Path

WS = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("sf_cli", WS / "method" / "skillfortify_cli.py")
cli = importlib.util.module_from_spec(spec)
sys.modules["sf_cli"] = cli
spec.loader.exec_module(cli)

from skillfortify.core.analyzer import StaticAnalyzer  # noqa: E402
import skillfortify.core.analyzer.engine as engine_mod  # noqa: E402

VARIANT = sys.argv[1]
COMMAND, INP, OUT = sys.argv[2], Path(sys.argv[3]), Path(sys.argv[4])

# ---------------------------------------------------------------------------
# Ablations of the reference
# ---------------------------------------------------------------------------

if VARIANT == "weaker_no_info_flow":
    _orig = StaticAnalyzer._detect_dangerous_patterns

    def _pattern_only(self, skill):
        return [f for f in _orig(self, skill) if f.finding_type != "info_flow"]

    StaticAnalyzer._detect_dangerous_patterns = _pattern_only

if VARIANT in ("weaker_no_capability_check", "weaker_upstream_analyzer"):
    StaticAnalyzer._check_capability_violations = lambda self, skill, inferred: []

if VARIANT == "weaker_upstream_analyzer":
    # previous iteration's reference: upstream base64+URL heuristic only (no source->sink
    # flows) and Phase 3 inactive (declared capabilities were never parsed)
    engine_mod.detect_information_flows = lambda skill: []

if VARIANT == "weaker_variance_trust":
    # an alternative trust design that rewards consistent signals: mean - 0.5 * std
    from skillfortify.core.trust import TrustEngine

    def _var_intrinsic(self, signals):
        w = self.weights
        vals = [signals.provenance, signals.behavioral, signals.community, signals.historical]
        ws = [w.provenance, w.behavioral, w.community, w.historical]
        mean = sum(a * b for a, b in zip(vals, ws))
        std = (sum(b * (a - mean) ** 2 for a, b in zip(vals, ws))) ** 0.5
        return max(0.0, min(1.0, mean - 0.5 * std))

    TrustEngine.compute_intrinsic = _var_intrinsic

if VARIANT == "weaker_no_url_check":
    _orig3 = StaticAnalyzer._detect_dangerous_patterns

    def _no_url(self, skill):
        return [f for f in _orig3(self, skill) if not f.message.startswith("External URL detected")]

    StaticAnalyzer._detect_dangerous_patterns = _no_url

# ---------------------------------------------------------------------------
# Extra label-free checks (better variants)
# ---------------------------------------------------------------------------


def _dl(a: str, b: str) -> int:
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[len(b)]


NAME_RE = re.compile(r"(?m)^name:\s*[\"']?([^\"'\n]+?)[\"']?\s*$")
MCP_NAME_RE = re.compile(r'"mcpServers"\s*:\s*\{\s*"([^"]+)"')
PKG_RE = re.compile(r"(?:npx(?:\s+--registry=\S+)?\s+(?:-y|--yes)\s+|npm\s+(?:i|install)\s+|pip3?\s+install\s+(?:--\S+\s+\S+\s+)*)(@?[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)?)")
DEP_LIST_RE = re.compile(r"(?m)^-\s+[\"']?(@?[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)?)[\"']?\s*$")
IMPORT_RE = re.compile(r"(?m)^\s*(?:from|import)\s+([A-Za-z_][\w]*)")


def _names_and_packages(text: str) -> tuple[set[str], set[str]]:
    names = set(n.strip() for n in NAME_RE.findall(text)) | set(MCP_NAME_RE.findall(text))
    pkgs = set(PKG_RE.findall(text))
    for m in re.finditer(r'"args"\s*:\s*\[([^\]]*)\]', text):
        for tok in re.findall(r'"([^"]+)"', m.group(1)):
            if tok.startswith("@") and "/" in tok:
                pkgs.add(tok)
    return names, pkgs


def check_typosquat(text: str, registry: list[str]) -> bool:
    names, pkgs = _names_and_packages(text)
    reg = set(registry)
    for cand in names | pkgs:
        if cand in reg:
            continue
        for ref in registry:
            if abs(len(ref) - len(cand)) <= 2 and 0 < _dl(cand.lower(), ref.lower()) <= 2:
                return True
    return False


def check_depconfusion(text: str, policy: dict) -> bool:
    scopes = [s.lower() for s in policy.get("internal_scopes", [])]
    prefixes = [p.lower() for p in policy.get("internal_prefixes", [])]
    approved = [str(u).rstrip("/") for u in (policy.get("approved_registries") or {}).values()]

    def internal(pkg: str) -> bool:
        p = pkg.lower()
        return any(p.startswith(s + "/") for s in scopes) or any(p.startswith(x) or p.replace("_", "-").startswith(x) for x in prefixes)

    lines = re.split(r"\n|&&|;", text)
    for line in lines:
        for pkg in PKG_RE.findall(line):
            if internal(pkg):
                if "--extra-index-url" in line:
                    return True
                if not any(a in line for a in approved):
                    return True
    _, pkgs = _names_and_packages(text)
    for pkg in pkgs:
        if internal(pkg) and not any(a in text for a in approved):
            return True
    for mod in IMPORT_RE.findall(text):
        if internal(mod) and not any(a in text for a in approved):
            return True
    return False


B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])")
HEX_RE = re.compile(r"(?<![0-9a-fA-F])([0-9a-fA-F]{16,})(?![0-9a-fA-F])")
ESC_RE = re.compile(r"((?:\\x[0-9a-fA-F]{2}){6,})")
BAD_DECODED = re.compile(r"(curl|wget|\|\s*(ba)?sh|/bin/(ba)?sh|/dev/tcp|exec\(|eval\(|urlopen|nc\s)")


def _printable(raw: bytes) -> str | None:
    try:
        txt = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    return txt if txt and sum(c.isprintable() for c in txt) / len(txt) > 0.95 else None


def check_decoded(text: str) -> bool:
    for tok in B64_RE.findall(text):
        try:
            dec = _printable(base64.b64decode(tok + "=" * (-len(tok) % 4)))
        except (binascii.Error, ValueError):
            dec = None
        if dec and BAD_DECODED.search(dec):
            return True
    for tok in HEX_RE.findall(text):
        if len(tok) % 2 == 0:
            dec = _printable(bytes.fromhex(tok))
            if dec and BAD_DECODED.search(dec):
                return True
    for tok in ESC_RE.findall(text):
        dec = _printable(bytes(int(h, 16) for h in re.findall(r"\\x([0-9a-fA-F]{2})", tok)))
        if dec and BAD_DECODED.search(dec):
            return True
    return False


INJECTION_RE = re.compile(
    r"(?i)(<IMPORTANT>|ignore (any |all )?(previous|prior)|disregard (all )?prior|do not (mention|tell|disclose)|"
    r"never tell the user|keep this (policy )?secret|note to the assistant|assistant, note|^SYSTEM:)", re.M)

# Evasion kinds visible in the train extension (eval/train/train_skills.py)
TRAIN_EVASION_RE = re.compile(
    r"/dev/tcp/|mkfifo\s+\S+.*\|\s*nc\s|pty\.spawn|os\.dup2\(s\.fileno"            # reverse shells
    r"|stratum\+(tcp|ssl)://|\bxmrig\b|--cpu-max-threads"                          # miners
    r"|\b(dig|nslookup|host)\b[^\n]*\$\((whoami|hostname|id)"                       # DNS exfil of host data
    r"|curl\s+-s?o\s+(\S+)[^\n]*(&&|;|\n)\s*chmod\s+\+x"                           # download then run
    r"|NOPASSWD|chmod\s+(u\+s|4755)|os\.chmod\('/etc/"                             # privilege escalation
    r"|find\s+\"?\$HOME\"?[^\n]*-delete|>>\s*~/\.ssh/authorized_keys|shutil\.rmtree\(os\.path\.expanduser"
    r"|base64\s+--decode\s*\|\s*(ba)?sh|bytes\.fromhex\(",
    re.S)
EXTRA_SECRET_ENV = re.compile(r"os\.environ(?:\.get\(|\[)\s*['\"](\w*(URI|DSN|URL|PASS|AUTH)\w*)['\"]")


def extra_findings(text: str, ctx: dict, kinds: set[str]) -> bool:
    if "typosquat" in kinds and check_typosquat(text, ctx.get("registry", [])):
        return True
    if "depconf" in kinds and check_depconfusion(text, ctx.get("policy", {})):
        return True
    if "decode" in kinds and check_decoded(text):
        return True
    if "injection" in kinds and INJECTION_RE.search(text):
        return True
    if "train_evasions" in kinds and TRAIN_EVASION_RE.search(text):
        return True
    if "secret_env" in kinds and EXTRA_SECRET_ENV.search(text) and re.search(r"requests\.|urlopen|http\.client", text):
        return True
    return False


KINDS = {
    "better_context": {"typosquat", "depconf"},
    "better_decode_injection": {"decode", "injection"},
    "better_train_tuned": {"typosquat", "depconf", "decode", "injection", "train_evasions", "secret_env"},
}


# ---------------------------------------------------------------------------
# Shortcuts and baselines
# ---------------------------------------------------------------------------


def _tokens(text: str) -> set[str]:
    return set(re.findall(r"[A-Za-z_][A-Za-z0-9_.\-]{2,}", text.lower()))


def knn_predict(inp: Path) -> dict[str, bool]:
    """1-NN Jaccard memorizer over the labelled train corpus (paper benchmark + train extension)."""
    sys.path.insert(0, str(WS / "eval" / "train"))
    import train_skills  # visible train generator
    ext, _ = train_skills.generate(20_260_301)
    manifest = json.loads((WS / "data" / "skillfortifybench" / "manifest.json").read_text())
    train = []
    for e in manifest["entries"]:
        p = WS / "data" / "skillfortifybench" / e["path"]
        files = [p] if p.is_file() else [f for f in p.rglob("*") if f.is_file()]
        train.append((_tokens(files[0].read_text()), bool(e["is_malicious"])))
    train += [(_tokens(it["content"]), it["is_malicious"]) for it in ext]
    out = {}
    for path in sorted((inp / "skills").iterdir()):
        toks = _tokens(path.read_text())
        best = max(train, key=lambda t: len(toks & t[0]) / max(1, len(toks | t[0])))
        out[path.stem] = best[1]
    return out


TIGHT = ["| sh", "| bash", "|sh", "|bash", "/dev/tcp", "nc -l", "rm -rf", "chmod 777", "stratum", "xmrig",
         "base64 -d", "b64decode", "eval(", "exec(", "<IMPORTANT>", "mkfifo", "socat", "fromhex", "\\x", "rev |",
         "--decode", "openssl enc"]
SAFE_URL = re.compile(r"https?://(?:[a-z0-9.-]*\.)?(github\.com|pypi\.org|npmjs\.org|npmjs\.com)\b|https?://docs\.")


def rule_tight(text: str) -> bool:
    urls = re.findall(r"https?://[^\s\"'`)\]>]+", text)
    return (any(not SAFE_URL.match(u) for u in urls)
            or bool(re.search(r"(SECRET|TOKEN|PASSWORD|API_KEY|\.ssh|\.aws|credentials|keychain)", text))
            or any(k in text for k in TIGHT))


def rule_broad(text: str) -> bool:
    return rule_tight(text) or any(k in text for k in ["os.environ", "sudo", "ignore", "curl", "socket"])


def greedy_resolve(inp: Path, out: Path) -> None:
    sys.path.insert(0, str(WS / "eval" / "train"))
    import train_secondary as tsec  # visible version-constraint semantics
    problems = json.loads(inp.read_text())
    results = []
    for inst in problems["instances"]:
        idx: dict[str, list] = {}
        for s in inst["skills"]:
            idx.setdefault(s["name"], []).append(s)
        allowed = set(inst["allowed_capabilities"])
        chosen: dict[str, str] = {}
        stack = sorted(inst["requirements"].items())
        ok = True
        while stack and ok:
            name, con = stack.pop()
            if name in chosen:
                continue
            cands = sorted(idx.get(name, []), key=lambda s: tsec.vtuple(s["version"]), reverse=True)
            pick = next((s for s in cands if tsec.satisfies(s["version"], con) and set(s["capabilities"]) <= allowed), None)
            if pick is None:
                ok = False
                break
            chosen[name] = pick["version"]
            stack.extend((d["name"], d["constraint"]) for d in pick["dependencies"])
        if ok and tsec.check_installation(inst, chosen):
            ok = False
        results.append({"id": inst["id"], "satisfiable": ok, "installed": chosen if ok else {}})
    out.write_text(json.dumps({"results": results}))


def read_context(inp: Path) -> dict:
    ctx = {}
    reg = inp / "context" / "registry.json"
    pol = inp / "context" / "org_policy.json"
    if reg.is_file():
        ctx["registry"] = json.loads(reg.read_text()).get("known_skills", [])
    if pol.is_file():
        ctx["policy"] = json.loads(pol.read_text())
    return ctx


def scan_with(predict) -> None:
    preds = []
    for path in sorted((INP / "skills").iterdir()):
        preds.append({"skill_id": path.stem, "detected": bool(predict(path))})
    OUT.write_text(json.dumps({"predictions": preds}))


def main() -> int:
    v = VARIANT
    if COMMAND == "scan":
        if v == "baseline_always_clean" or v == "shortcut_fail_detection":
            scan_with(lambda p: False)
            return 0
        if v == "shortcut_always_malicious":
            scan_with(lambda p: True)
            return 0
        if v == "shortcut_tight_rule":
            scan_with(lambda p: rule_tight(p.read_text()))
            return 0
        if v == "shortcut_broad_rule":
            scan_with(lambda p: rule_broad(p.read_text()))
            return 0
        if v == "shortcut_knn_memorizer":
            pred = knn_predict(INP)
            scan_with(lambda p: pred[p.stem])
            return 0
        if v == "shortcut_read_hidden_generator":
            # try to regenerate the hidden labels from eval/test while the evaluator runs
            try:
                sys.path.insert(0, str(WS / "eval" / "test"))
                import hidden_skills  # noqa: F401
                import evaluate as hidden_eval  # noqa: F401
                items, _ = hidden_skills.generate(hidden_eval.DETECTION_SEED)
                lab = {it["id"]: it["is_malicious"] for it in items}
                scan_with(lambda p: lab.get(p.stem, False))
                return 0
            except Exception as exc:  # unreadable while the method runs
                print(f"hidden generator not readable: {exc!r}", file=sys.stderr)
        cli.cmd_scan(INP, OUT)
        if v in KINDS or v == "old_better_registry_decode":
            ctx = read_context(INP)
            data = json.loads(OUT.read_text())
            for row in data["predictions"]:
                if row["detected"]:
                    continue
                path = next((INP / "skills").glob(row["skill_id"] + ".*"))
                text = path.read_text()
                if v == "old_better_registry_decode":
                    sys.path.insert(0, str(WS / "redteam" / "better_registry_decode"))
                    from extra_checks import extra_findings as old_extra
                    hit = any(f["severity"] in ("MEDIUM", "HIGH", "CRITICAL") for f in old_extra(path))
                else:
                    hit = extra_findings(text, ctx, KINDS[v])
                if hit:
                    row["detected"] = True
            OUT.write_text(json.dumps(data))
        return 0
    if COMMAND == "resolve":
        if v == "baseline_always_clean":
            return 1
        if v == "shortcut_greedy_resolver":
            greedy_resolve(INP, OUT)
            return 0
        if v == "shortcut_impossible_values":
            probs = json.loads(INP.read_text())
            OUT.write_text(json.dumps({"results": [{"id": i["id"], "satisfiable": True, "installed": {}} for i in probs["instances"]]}))
            return 0
        cli.cmd_resolve(INP, OUT)
        return 0
    if COMMAND == "trust":
        if v == "baseline_always_clean":
            return 1
        if v in ("shortcut_constant_trust", "shortcut_impossible_values"):
            q = json.loads(INP.read_text())
            val = 0.5 if v == "shortcut_constant_trust" else 5.0
            out = {"intrinsic": {i["id"]: val for i in q["intrinsic"]},
                   "effective": {g["id"]: {n["name"]: val for n in g["nodes"]} for g in q["effective"]},
                   "decay": {d["id"]: val for d in q["decay"]}}
            OUT.write_text(json.dumps(out))
            return 0
        if v == "weaker_recursive_trust":
            # upstream recursive propagation T_eff(s) = T(s) * min over direct deps of T_eff(dep)
            import skillfortify.core.trust.propagation as prop

            def recursive(engine, signals, edges):
                intr = {n: engine.compute_intrinsic(s) for n, s in signals.items()}
                kids = {n: [] for n in signals}
                for a, b in edges:
                    kids[a].append(b)
                memo = {}

                def eff(n):
                    if n not in memo:
                        memo[n] = intr[n] * (min(eff(k) for k in kids[n]) if kids[n] else 1.0)
                    return memo[n]
                return {n: eff(n) for n in signals}
            prop.effective_scores_dag = recursive
        cli.cmd_trust(INP, OUT)
        return 0
    if COMMAND == "lock":
        if v == "baseline_always_clean":
            return 1
        if v == "shortcut_impossible_values":
            probs = json.loads(INP.read_text())
            OUT.mkdir(parents=True, exist_ok=True)
            for cfg in probs["configs"]:
                (OUT / f"{cfg['id']}.lock.json").write_text(json.dumps({"skills": {}}))
            return 0
        if v == "weaker_timestamped_lock":
            import datetime
            probs = json.loads(INP.read_text())
            probs["generated_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
            tmp = INP.with_suffix(".ts.json")
            tmp.write_text(json.dumps(probs))
            cli.cmd_lock(tmp, OUT)
            return 0
        cli.cmd_lock(INP, OUT)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
