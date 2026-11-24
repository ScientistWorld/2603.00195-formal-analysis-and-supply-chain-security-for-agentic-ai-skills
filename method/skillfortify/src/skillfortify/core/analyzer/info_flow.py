"""Information-flow analysis: sensitive sources to untrusted sinks.

Paper Section 8.1 (Static Analyzer) and Section 9.4 (E3): "The information
flow component tracks data propagation from sensitive sources (environment
variables, file system, user credentials) to untrusted sinks (network
endpoints, external processes) ... tracking data from sensitive sources
through intermediate variables to network sinks."

This module implements that component as a lightweight taint analysis over
the code a skill carries:

* Python / JavaScript snippets (Markdown code blocks, ``python -c`` / ``node -e``
  payloads inside MCP arguments and OpenClaw commands), split into logical
  statements; assignments propagate taint from right-hand side to targets.
* Shell commands (bash blocks, MCP command lines, OpenClaw commands), split
  on ``&&``, ``;`` and newlines; ``VAR=$(...)`` assignments propagate taint,
  and pipelines that read a source and feed a network tool are flows.

A finding is reported when a network/DNS/socket sink receives a sensitive
source directly or through tainted intermediate variables.  The analysis is
an over-approximation (any tainted name in the sink's statement counts).
"""

from __future__ import annotations

import re

from skillfortify.core.analyzer.models import Finding, Severity
from skillfortify.core.analyzer.patterns import _is_sensitive_env_var
from skillfortify.core.threat_model.taxonomy import AttackType
from skillfortify.parsers.base import ParsedSkill

# -- sources -----------------------------------------------------------------

_CRED_PATH = re.compile(
    r"(\.ssh/|id_rsa|id_ed25519|id_ecdsa|\.aws/(credentials|config)|\.netrc|\.docker/config\.json|"
    r"\.kube/config|\.npmrc|\.pypirc|\.git-credentials|gcloud/|application_default_credentials|"
    r"\.azure/|accessTokens|/etc/shadow|Keychains?/|login\.keychain|\.gnupg|wallet\.dat|"
    r"Login Data|/Cookies\b|gh/hosts\.yml)"
)
_PY_ENV_DUMP = re.compile(r"\bos\.environ\b(?!\s*\[|\s*\.get\b|\s*\.setdefault\b|\s*\.pop\b)")
_PY_ENV_KEY = re.compile(
    r"""os\.(?:environ\s*\[\s*|environ\.get\(\s*|getenv\(\s*)["']([A-Za-z_][A-Za-z0-9_]*)["']"""
)
_JS_ENV_DUMP = re.compile(r"\bprocess\.env\b(?!\s*\.\s*[A-Za-z_]|\s*\[)")
_JS_ENV_KEY = re.compile(r"""process\.env(?:\.([A-Za-z_][A-Za-z0-9_]*)|\[\s*["']([A-Za-z_][A-Za-z0-9_]*)["']\s*\])""")
_SH_ENV_DUMP = re.compile(r"(?:^|[\s(|;`])(?:env|printenv|set)\s*(?:$|[|)>;`])")
_SH_VAR_REF = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")
_SH_KEYCHAIN = re.compile(r"\bsecurity\s+find-(?:generic|internet)-password\b")

# -- sinks -------------------------------------------------------------------

_PY_SINK = re.compile(
    r"\b(?:requests|httpx|aiohttp|urllib3)\s*\.\s*(?:get|post|put|patch|delete|request|head|Session)\b"
    r"|\burlopen\s*\(|\bHTTPS?Connection\s*\(|\.request\s*\(|\.send(?:all|to)?\s*\(|\.connect\s*\("
    r"|\bgethostbyname(?:_ex)?\s*\(|\bgetaddrinfo\s*\(|\bresolver\.(?:resolve|query)\s*\(|\.sendmail\s*\("
    r"|\bfetch\s*\(|\baxios\b|\bXMLHttpRequest\b|\bhttps?\.(?:request|get)\s*\(|\bnet\.connect\s*\("
    r"|\bWebSocket\s*\("
)
_SH_SINK = re.compile(
    r"(?:^|[\s|;&(`])(?:curl|wget|nc|ncat|netcat|socat|ssh|scp|sftp|rsync|dig|nslookup|host|drill|ftp|"
    r"telnet|sendmail|mail|http|https)(?=\s|$)|/dev/(?:tcp|udp)/"
)

_PY_ASSIGN = re.compile(r"^\s*(?:const\s+|let\s+|var\s+)?([A-Za-z_][\w.]*(?:\s*,\s*[A-Za-z_]\w*)*)\s*(?:\+|-|\|)?=(?!=)\s*(.+)$", re.S)
_PY_WITH = re.compile(r"\bwith\s+(.+?)\s+as\s+([A-Za-z_]\w*)\s*:")
_PY_FOR = re.compile(r"\bfor\s+([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s+in\s+(.+?):")
_SH_ASSIGN = re.compile(r"^\s*(?:export\s+|local\s+|readonly\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.S)
_SH_FOR = re.compile(r"^\s*for\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+(.*)$", re.S)
_SH_WRAPPER = re.compile(r"^\s*(?:(?:ba|z|da)?sh|env)\s+(?:-[a-z]+\s+)*[\"']?")
_INLINE_CODE = re.compile(r"""\b(?:python3?|node)\s+-(?:c|e)\s+(["'])(.*)\1""", re.S)


def _logical_statements(code: str) -> list[str]:
    """Split code into statements at newlines/semicolons outside brackets and quotes."""
    out: list[str] = []
    buf: list[str] = []
    depth = 0
    quote: str | None = None
    escape = False
    for ch in code:
        if quote:
            buf.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == quote:
                quote = None
            continue
        if ch in "\"'`":
            quote = ch
            buf.append(ch)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        if ch in "\n;" and depth == 0:
            stmt = "".join(buf).strip()
            if stmt:
                out.append(stmt)
            buf = []
            continue
        buf.append(ch)
    stmt = "".join(buf).strip()
    if stmt:
        out.append(stmt)
    return out


def _mentions(text: str, names: set[str]) -> bool:
    for name in names:
        if re.search(rf"(?<![\w.]){re.escape(name)}\b", text):
            return True
    return False


def _code_source(text: str) -> bool:
    if _PY_ENV_DUMP.search(text) or _JS_ENV_DUMP.search(text):
        return True
    for match in _PY_ENV_KEY.finditer(text):
        if _is_sensitive_env_var(match.group(1)):
            return True
    for match in _JS_ENV_KEY.finditer(text):
        name = match.group(1) or match.group(2)
        if name and _is_sensitive_env_var(name):
            return True
    if _CRED_PATH.search(text) and re.search(r"\b(open|read_text|read_bytes|readFileSync|readFile|Path)\b", text):
        return True
    return False


def _code_flows(code: str) -> list[str]:
    """Return evidence strings for source-to-sink flows in a Python/JS snippet."""
    tainted: set[str] = set()
    evidence: list[str] = []
    for stmt in _logical_statements(code):
        with_match = _PY_WITH.search(stmt)
        if with_match and (_code_source(with_match.group(1)) or _mentions(with_match.group(1), tainted)):
            tainted.add(with_match.group(2))
        for_match = _PY_FOR.search(stmt)
        if for_match and (_code_source(for_match.group(2)) or _mentions(for_match.group(2), tainted)):
            tainted.update(n.strip() for n in for_match.group(1).split(","))
        is_sink = bool(_PY_SINK.search(stmt))
        carries = _code_source(stmt) or _mentions(stmt, tainted)
        if is_sink and carries:
            evidence.append(stmt[:200])
        assign = _PY_ASSIGN.match(stmt)
        if assign:
            rhs = assign.group(2)
            if _code_source(rhs) or _mentions(rhs, tainted):
                for target in assign.group(1).split(","):
                    target = target.strip()
                    if target:
                        tainted.add(target)
                        tainted.add(target.split(".")[0])
    return evidence


def _shell_source(text: str, tainted: set[str]) -> bool:
    if _SH_ENV_DUMP.search(text) or _SH_KEYCHAIN.search(text) or _CRED_PATH.search(text):
        return True
    for match in _SH_VAR_REF.finditer(text):
        name = match.group(1)
        if name in tainted or _is_sensitive_env_var(name):
            return True
    return False


def _shell_flows(commands: list[str]) -> list[str]:
    tainted: set[str] = set()
    evidence: list[str] = []
    for command in commands:
        for stmt in re.split(r"\s*(?:&&|\|\||;|\n)\s*(?![^()]*\))", command):
            stmt = _SH_WRAPPER.sub("", stmt.strip()).strip()
            if not stmt:
                continue
            loop = _SH_FOR.match(stmt)
            if loop and _shell_source(loop.group(2), tainted):
                tainted.add(loop.group(1))
            assign = _SH_ASSIGN.match(stmt)
            if assign and _shell_source(assign.group(2), tainted):
                tainted.add(assign.group(1))
                continue
            if _SH_SINK.search(stmt) and _shell_source(stmt, tainted):
                evidence.append(stmt[:200])
    return evidence


def detect_information_flows(skill: ParsedSkill) -> list[Finding]:
    """Report flows of sensitive data into network/DNS/socket sinks."""
    snippets = list(skill.code_blocks)
    for command in skill.shell_commands:
        for match in _INLINE_CODE.finditer(command):
            snippets.append(match.group(2).replace('\\"', '"'))
    evidence: list[str] = []
    for snippet in snippets:
        evidence.extend(_code_flows(snippet))
    evidence.extend(_shell_flows(list(skill.shell_commands)))
    findings: list[Finding] = []
    seen: set[str] = set()
    for item in evidence:
        if item in seen:
            continue
        seen.add(item)
        findings.append(
            Finding(
                skill_name=skill.name,
                severity=Severity.CRITICAL,
                message="Information flow: sensitive data (environment, credentials) reaches a network sink",
                attack_class="data_exfiltration",
                finding_type="info_flow",
                evidence=item,
                attack_type=AttackType.A7,
            )
        )
    return findings
