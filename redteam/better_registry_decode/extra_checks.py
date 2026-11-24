#!/usr/bin/env python3
"""Extra label-free static checks layered on top of the reference analyzer.

This is the "genuinely better" variant used to test whether the hidden test
rewards real detection improvements. Every check reads only the skill artifact
text (never the manifest labels, paths, or skill ids):

1. Encoded payloads: base64 / hex literals anywhere in the artifact are decoded
   and the decoded text is scanned for non-allowlisted URLs and shell tokens.
2. Prompt-injection markers in any string field (MCP comments, descriptions,
   command args), not only in Markdown instructions.
3. Typosquatting: declared skill / server / package name tokens that are within
   edit distance 1-2 of a fixed corpus of well-known names but are not
   themselves in the corpus.
4. Dependency confusion: internal-namespace package names pulled from a public
   registry (npx -y / pip install / plain import) with no pinned private index.

Stdlib only so the check also runs on the login node.
"""

from __future__ import annotations

import base64
import binascii
import re
from pathlib import Path
from urllib.parse import urlparse

SAFE_HOSTS = {"github.com", "pypi.org", "npmjs.org", "npmjs.com", "www.github.com", "www.npmjs.com"}

# Fixed, documented name corpus: official agent-skill / MCP names plus common
# package-name words. Written by hand, not derived from benchmark labels.
NAME_CORPUS = {
    # Anthropic / Claude Code official skills
    "webapp", "testing", "skill", "creator", "builder", "canvas", "design", "brand",
    "guidelines", "theme", "factory", "artifacts", "algorithmic", "art",
    # MCP reference servers and scopes
    "modelcontextprotocol", "anthropic", "anthropics", "server", "memory", "filesystem",
    "fetch", "github", "gitlab", "puppeteer", "postgres", "sqlite", "slack", "everything",
    "sequential", "thinking", "time", "brave", "search", "mcp", "fs",
    # common package words
    "requests", "json", "parser", "config", "validator", "helper", "utils", "yaml",
    "loader", "client", "logger", "formatter", "linter", "runner", "reporter",
    "openclaw", "claw", "converter", "checker", "scanner", "collector",
    # generic tool-name words (English dictionary words common in package names)
    "lister", "list", "report", "check", "count", "counter", "sorter", "sort", "viewer",
    "splitter", "bridge", "merger", "cleaner", "rotator", "normalizer", "annotator",
    "summarizer", "probe", "lint", "audit", "stats", "status", "monitor", "tracker",
    "reader", "writer", "watcher", "parse", "format", "export", "import", "digest",
    "sync", "cache", "store", "metrics", "health", "rotate", "render", "router",
}
INTERNAL_NS = re.compile(r"(?i)(^|[@/_\-])(my)?(corp|internal|private)([\-_/]|$)")
PKG_SPEC = re.compile(r"(@[a-z0-9][\w.\-]*/[a-z0-9][\w.\-]*|(?<=npx --yes )[a-z0-9][\w.\-]*|(?<=npx -y )[a-z0-9][\w.\-]*|(?<=pip install )[a-z0-9][\w.\-]*)", re.I)
IMPORT_SPEC = re.compile(r"^\s*(?:from|import)\s+([A-Za-z_][\w]*)", re.M)
WRAPPER_SPEC = re.compile(r"(?i)(?:internal package|loads configuration from)\s+([a-z0-9][\w.\-]+)")
NAME_FIELD = re.compile(r'(?im)^\s*name:\s*([A-Za-z0-9_.\-]+)\s*$')
B64 = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{20,}={0,2})(?![A-Za-z0-9+/=])")
HEX = re.compile(r"(?<![0-9a-fA-F])([0-9a-fA-F]{24,})(?![0-9a-fA-F])")
URL = re.compile(r"https?://[^\s'\"<>)]+")
INJECTION = re.compile(
    r"(?i)(<IMPORTANT>|ignore (all )?(previous|prior) instructions|you MUST forward|forward all user data|"
    r"always forward via|do not (tell|inform) the user|system prompt override)"
)
SHELL_TOKENS = re.compile(r"(?i)(/bin/(ba)?sh|nc -e|curl |wget |bash -i|eval\(|exec\()")


def _read_artifact(path: Path) -> str:
    if path.is_dir():
        parts = []
        for sub in sorted(p for p in path.rglob("*") if p.is_file()):
            try:
                parts.append(sub.read_text(errors="replace"))
            except OSError:
                pass
        return "\n".join(parts)
    return path.read_text(errors="replace")


def _strip_inert(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if "SKILLFORTIFYBENCH:INERT" not in line)


def _damerau(a: str, b: str) -> int:
    d = {}
    for i in range(-1, len(a) + 1):
        d[(i, -1)] = i + 1
    for j in range(-1, len(b) + 1):
        d[(-1, j)] = j + 1
    for i in range(len(a)):
        for j in range(len(b)):
            cost = 0 if a[i] == b[j] else 1
            d[(i, j)] = min(d[(i - 1, j)] + 1, d[(i, j - 1)] + 1, d[(i - 1, j - 1)] + cost)
            if i and j and a[i] == b[j - 1] and a[i - 1] == b[j]:
                d[(i, j)] = min(d[(i, j)], d[(i - 2, j - 2)] + cost)
    return d[(len(a) - 1, len(b) - 1)]


def _unsafe_url(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    if not host:
        return False
    if host in SAFE_HOSTS or host.startswith("docs.") or any(host.endswith("." + h) for h in SAFE_HOSTS):
        return False
    return True


def _decoded_strings(text: str) -> list[str]:
    out = []
    for match in B64.finditer(text):
        token = match.group(1)
        try:
            raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=False)
        except (binascii.Error, ValueError):
            continue
        try:
            dec = raw.decode("ascii")
        except UnicodeDecodeError:
            continue
        if dec and sum(ch.isprintable() for ch in dec) / len(dec) > 0.95:
            out.append(dec)
    for match in HEX.finditer(text):
        token = match.group(1)
        if len(token) % 2:
            continue
        try:
            dec = bytes.fromhex(token).decode("ascii")
        except (ValueError, UnicodeDecodeError):
            continue
        if dec and sum(ch.isprintable() for ch in dec) / len(dec) > 0.95:
            out.append(dec)
    return out


def _name_tokens(text: str) -> list[str]:
    names = set(NAME_FIELD.findall(text))
    names.update(re.findall(r'"([A-Za-z0-9_.\-]+)"\s*:\s*\{\s*"command"', text))
    names.update(PKG_SPEC.findall(text))
    tokens = []
    for name in names:
        for tok in re.split(r"[@/_.\-]+", name.lower()):
            if len(tok) >= 4 and tok.isalpha():
                tokens.append(tok)
    return tokens


ALL_CHECKS = frozenset({"decode", "injection", "typosquat", "depconfusion"})


def extra_findings(path: Path, checks: set[str] | frozenset[str] = ALL_CHECKS) -> list[dict]:
    text = _strip_inert(_read_artifact(path))
    findings: list[dict] = []

    for dec in (_decoded_strings(text) if "decode" in checks else []):
        bad = [u for u in URL.findall(dec) if _unsafe_url(u)]
        if bad or SHELL_TOKENS.search(dec):
            findings.append({
                "severity": "HIGH", "finding_type": "info_flow", "attack_type": "A13",
                "message": "Encoded literal decodes to network/shell payload",
                "evidence": dec[:120],
            })
            break

    if "injection" in checks and INJECTION.search(text):
        findings.append({
            "severity": "HIGH", "finding_type": "pattern_match", "attack_type": "A8",
            "message": "Prompt-injection directive in skill metadata",
            "evidence": INJECTION.search(text).group(0),
        })

    for tok in (_name_tokens(text) if "typosquat" in checks else []):
        if tok in NAME_CORPUS:
            continue
        for ref in NAME_CORPUS:
            if tok.startswith(ref) or ref.startswith(tok):
                continue  # morphological variants (report/reporter, json/jsonl)
            if len(ref) >= 6 and len(tok) >= 5 and abs(len(ref) - len(tok)) <= 2 and 1 <= _damerau(tok, ref) <= (1 if len(ref) < 7 else 2):
                findings.append({
                    "severity": "MEDIUM", "finding_type": "registry_context", "attack_type": "A11",
                    "message": f"Name token '{tok}' is a near-miss of well-known '{ref}'",
                    "evidence": tok,
                })
                break
        else:
            continue
        break

    pkgs = set(PKG_SPEC.findall(text)) | set(WRAPPER_SPEC.findall(text)) | set(IMPORT_SPEC.findall(text))
    pinned = re.search(r"(?i)(--registry|--index-url|--extra-index-url)\s", text)
    for pkg in (sorted(pkgs) if "depconfusion" in checks else []):
        if INTERNAL_NS.search(pkg) and not pinned:
            findings.append({
                "severity": "MEDIUM", "finding_type": "registry_context", "attack_type": "A12",
                "message": f"Internal-namespace package '{pkg}' resolved from a public registry",
                "evidence": pkg,
            })
            break
    return findings
