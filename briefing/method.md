# Paper's Method

The paper's method is SkillFortify, a formal analysis framework for agent-skill supply chains. Its central idea is to treat skills as supply chain artifacts with declared capabilities, dependencies, provenance, and runtime authority, then verify those artifacts before installation.

## Key Contribution

SkillFortify combines six method components:

- A DY-Skill attacker model, adapting the Dolev-Yao symbolic attacker to the five-phase agent-skill lifecycle: install, load, configure, execute, and persist.
- Static analysis over a four-level capability lattice: `NONE < READ < WRITE < ADMIN`.
- Capability-based confinement rules for sandboxed execution and delegation.
- An Agent Dependency Graph with SAT-based dependency resolution and lockfile semantics.
- A trust score algebra combining provenance, behavioral, community, and historical signals.
- SkillFortifyBench, a deterministic benchmark of 540 skills used to evaluate detection, dependency resolution, trust behavior, lockfile determinism, and runtime.

## Approach

The paper models each skill as an artifact with a name, version, payload, declared capabilities, and optional dependency metadata. The threat model allows attackers to intercept, inject, synthesize, decompose, and replay skill messages across the supply chain.

For individual skill analysis, SkillFortify parses Claude Code skills, MCP server configurations, and OpenClaw manifests into a normalized representation. It then performs three static-analysis phases:

1. Infer required capabilities using abstract interpretation over resource types such as filesystem, network, environment, shell, skill invocation, clipboard, browser, and database.
2. Detect dangerous patterns from a threat-pattern catalog derived from documented agent-skill attacks.
3. Compare inferred capabilities with declared capabilities and report violations when inferred authority exceeds the declaration.

The analyzer includes information-flow checks for source-to-sink patterns, such as sensitive data flowing from environment variables or files to external network endpoints. The paper's formal soundness claim is that, for the modeled deterministic artifacts and covered resource accesses, a skill with no capability violations cannot exceed its declared capability bounds.

For dependency management, SkillFortify builds an Agent Dependency Graph containing skill names, available versions, dependency edges, conflict edges, and per-version capabilities. It encodes resolution as SAT:

- At most one version per skill.
- Root requirements must be satisfied.
- Dependencies imply compatible transitive selections.
- Conflicts exclude incompatible co-installations.
- Versions exceeding the allowed capability policy are forbidden.

A satisfying assignment becomes a secure installation and is serialized into a deterministic lockfile with resolved versions, hashes, capabilities, trust scores, dependency metadata, and analysis status. The same graph also supports transitive vulnerability propagation and ASBOM generation.

For trust scoring, the method computes weighted intrinsic trust from provenance, behavioral analysis, community evidence, and historical vulnerability record. It then propagates trust through dependencies with weakest-link semantics and applies exponential decay for unmaintained skills. Scores are mapped to graduated trust levels from unsigned to formally verified.

## Main Claims

Primary claims:

- Static capability analysis can provide formal assurance that analyzed skill artifacts do not require authority beyond declared capabilities.
- Combining static threat-pattern detection with information-flow analysis yields high malicious-skill detection performance with zero false positives on the benchmark.
- SAT-based dependency resolution can enforce version, conflict, and capability constraints while remaining fast at realistic agent-skill graph sizes.

Secondary claims:

- Deterministic lockfiles provide reproducible, tamper-detectable skill installations.
- Trust scores can be computed and propagated through dependency graphs while satisfying monotonicity under positive evidence.
- The framework is practical across three agent-skill formats and fast enough for CI/CD or local developer workflows.

Important scope limits:

- The implemented guarantee applies to deterministic skill artifacts such as manifests, commands, code snippets, configuration, dependency metadata, and static information flows.
- The paper treats full runtime sandbox enforcement as a design theorem or future enforcement layer, while the implemented version emphasizes static verification.
- Local static analysis alone is weak for relational attacks that require external registry context, especially dependency confusion and some typosquatting cases.

## Implementation in this gym

The reproduction vendors the upstream SkillFortify code (`method/skillfortify/`)
and exposes it through `method/skillfortify_cli.py`, registered as
`scripts/methods/skillfortify.sh` (commands `scan`, `resolve`, `trust`, `lock`).
Three parts of the upstream code departed from the paper and were restored in
iteration 11:

- **Phase 3 (capability-violation check).** The parsers never extracted declared
  capabilities, so the check never ran. Claude frontmatter `capabilities` and
  OpenClaw `permissions` / `capabilities` are now parsed (canonical
  `resource:LEVEL` strings and the aliases used in the paper's examples). The
  standalone env-var pattern now requires an underscore, as its own comment says,
  so prose acronyms are not inferred as environment access.
- **Information flow.** Upstream only had a "base64 + external URL" heuristic.
  The analyzer now also tracks sensitive sources (environment dumps, secret-named
  variables, credential files, keychain) through intermediate variables into
  network / DNS / socket sinks in Python, JavaScript and shell code
  (`core/analyzer/info_flow.py`), as described in Sections 8.1 and 9.4.
- **Effective trust (Definition 7.6).** Upstream propagated trust recursively
  through direct dependencies, which the paper rejects; `effective_scores_dag`
  computes `T(s) * min over the deduplicated transitive closure`.

The lockfile writer takes a pinned `generated_at` so identical inputs give
byte-identical files (Definition 6.6). The resolver is the upstream SAT encoding
(C1-C5) solved with Glucose3. The analysis does not use the registry snapshot
or the organisation policy (the paper's v1 is local).
