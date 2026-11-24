# Problem Definition

This benchmark concerns security analysis for third-party skills, tools, or
plugins used by LLM-based agents. A candidate system receives agent-skill
artifacts (Claude Code skills, MCP server configurations, OpenClaw manifests)
together with registry metadata, and must decide which skills are unsafe to
install, resolve skill dependencies under version, conflict and security
constraints, score trust in a principled way, and produce reproducible lock
records, all without trusting the skill author.

## Research Question

Can an automated, local analysis determine whether agent skills are safe to
install and execute (high recall on malicious skills while leaving benign skills
alone), and support secure, reproducible dependency management?

## Why It Matters

Agent skills run inside privileged developer or enterprise environments. A
malicious or over-permissioned skill can steal credentials, exfiltrate files or
environment data (directly, via DNS, or hidden inside innocuous-looking
traffic), execute remote code, tamper with files, escalate privileges, open
reverse shells, mine cryptocurrency, inject instructions into the agent, or
abuse the supply chain itself through look-alike names (typosquatting) and
internal package names served from public registries (dependency confusion).
Blocking benign skills is also costly: in CI gating, false positives erode
trust in the tool.

## What is given

- Skill files under opaque names; nothing in a file name or directory reveals
  its label. Malicious behaviour is often spliced into an otherwise complete,
  legitimate-looking skill (a trojanised skill), so most of a malicious file's
  content can be indistinguishable from benign skills.
- A snapshot of well-known verified skill / package names, and the installing
  organisation's internal namespaces and approved internal registries (see
  `briefing/evaluation.md`).
- For dependency resolution: Agent Dependency Graphs with versions, version
  constraints, conflicts, per-version capability requirements and an allowed
  capability set.

## Success Criteria

A successful solution:

- flags malicious skills across all three formats and all 13 attack families,
  including variants written differently from any example it has seen;
- keeps the false-positive rate on benign skills near zero (above 5% the run
  fails); benign skills legitimately use allow-listed network APIs, shell
  utilities, base64 encoding, DNS lookups, non-secret environment variables
  and internal packages from approved registries;
- returns only secure installations, finds one whenever it exists, and
  reports unsatisfiable graphs as such;
- produces trust scores that respect positive evidence, propagate through
  dependencies with weakest-link semantics and decay with inactivity;
- writes byte-identical lockfiles for equivalent inputs, with content
  integrity hashes.

Wall-clock speed is not scored.
