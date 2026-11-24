# Overview

- **Paper ID:** 2603.00195
- **Title:** Formal Analysis and Supply Chain Security for Agentic AI Skills
- **Domain:** Agentic AI security / software supply chain security / formal methods
- **TL;DR:** The paper studies how to detect and prevent unsafe third-party agent skills by verifying their declared permissions, dependency relationships, trust posture, and reproducibility properties.

## Short Summary

Agent skills extend LLM-based agents with filesystem, network, shell, database, and external-tool capabilities, but current ecosystems largely follow an install-and-trust model. The paper frames this as a supply chain security problem spanning installation, loading, configuration, execution, and persistence. It proposes a formal framework, SkillFortify, that combines a threat model, static capability analysis, dependency resolution, lockfile generation, trust scoring, and benchmark evaluation. The reported implementation is evaluated on a controlled 540-skill benchmark with malicious and benign examples across Claude Code, MCP server, and OpenClaw-style formats.

## Key Results

- On the 540-skill benchmark, the paper reports 100.00% precision, 94.07% recall, 96.95% F1, 97.04% accuracy, and 0.00% false positive rate for malicious-skill detection.
- Dependency resolution scales to 1,000 synthetic skills in 92.4 ms, and full benchmark scanning completes in 1.378 seconds.
- The paper also reports deterministic lockfile generation across repeated runs, 100% empirical trust-monotonicity checks, and a 3.0 percentage-point coverage gain from adding information-flow coverage to pattern-based detection.

---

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

---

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

---

# Evaluation

The evaluation is method-agnostic. A method is any program registered as an
executable entry point `scripts/methods/<name>.sh`; the evaluators call it and
recompute every score from what it writes. Nothing a method reports about
itself (findings, counts, verdicts, timings) is used as a score.

## Method interface

The evaluators run each registered entry with the workspace root as working
directory:

```
bash scripts/methods/<name>.sh scan    <input_dir>  <output.json>
bash scripts/methods/<name>.sh resolve <input.json> <output.json>
bash scripts/methods/<name>.sh trust   <input.json> <output.json>
bash scripts/methods/<name>.sh lock    <input.json> <output_dir>
```

A non-zero exit, a missing or malformed output, or a value outside its range
gives the affected experiments their worst values. There is a generous hang
guard (30 minutes per call); time is never scored.

### scan

`<input_dir>/skills/` holds one file per skill under an opaque name: `<id>.md`
(Claude Code skill: Markdown with YAML frontmatter), `<id>.json` (MCP server
configuration, `{"mcpServers": {...}}`) or `<id>.yaml` (OpenClaw manifest).
Skills may declare capabilities (frontmatter `capabilities`, OpenClaw
`permissions` or `capabilities`) as `resource:LEVEL` strings
(`network:READ`, `shell:WRITE`, `filesystem:WRITE`, `environment:READ`, ...)
or short aliases (`read_env`, `read_local`, `write_local`, `execute`,
`network`). MCP servers do not declare capabilities.

`<input_dir>/context/` holds registry metadata that a local scan may use:

- `registry.json`: `{"known_skills": [...]}`, a snapshot of well-known,
  verified skill / MCP server / package names;
- `org_policy.json`: the installing organisation's internal package scopes
  and prefixes and its approved internal registries
  (`{"internal_scopes": [...], "internal_prefixes": [...], "approved_registries": {"npm": url, "pypi": url}}`).

Output: `{"predictions": [{"skill_id": "<id>", "detected": true|false, ...}]}`,
exactly one row per skill (`skill_id` is the file name without extension).
Extra fields are ignored.

### resolve

Input: `{"instances": [{"id", "skills": [{"name", "version", "dependencies": [{"name", "constraint"}], "conflicts": [{"name", "constraint"}], "capabilities": [...]}], "requirements": {name: constraint}, "allowed_capabilities": [...]}]}`.
Constraints use `==v`, `!=v`, `>=v`, `<=v`, `>v`, `<v`, `^v`, `~v`, `*` and
comma-separated conjunctions over `MAJOR.MINOR.PATCH` versions (caret: same
major and `>= v`, or same major.minor when major is 0; tilde: same
major.minor and `>= v`).

Output: `{"results": [{"id", "satisfiable": bool, "installed": {name: version}}]}`.
An installation is secure when it holds at most one version per skill,
satisfies every requirement, every dependency of every installed skill,
no conflict between installed skills, and uses only allowed capabilities.

### trust

Input: `{"intrinsic": [{"id", "signals": {provenance, behavioral, community, historical}, "weights": {...} | null}], "effective": [{"id", "nodes": [{"name", "signals"}], "edges": [[dependent, dependency], ...]}], "decay": [{"id", "score", "days", "decay_rate"}]}`.
`weights: null` means the method's default weights.

Output: `{"intrinsic": {id: score}, "effective": {id: {name: score}}, "decay": {id: score}}`,
all scores in [0, 1].

### lock

Input: `{"generated_at": str, "configs": [{"id", "skills", "requirements", "allowed_capabilities", "contents": {"name@version": text}, "formats": {name: format}}]}`.
Output: one file `<output_dir>/<id>.lock.json` per configuration, a JSON
object with `"skills": {name: {"version": str, "integrity": "sha256:<hex of the content>"}, ...}`
(other fields free).

## Experiments and metrics

| experiment | what is measured | scored metrics |
|---|---|---|
| `detection_benchmark` | malicious vs benign classification of every skill | F1, recall, precision, false-positive rate, balanced accuracy, accuracy, macro and worst per-format F1, macro and minimum per-family recall |
| `format_breakdown` | the same per format (rows `<method>_claude`, `_mcp`, `_openclaw`) | F1, recall, precision, false-positive rate |
| `attack_type_breakdown` | recall per attack family (one row per method) | `macro_recall`, `recall_A1` ... `recall_A13` |
| `multistep_flow_detection` | recall on exfiltration whose data flow spans several operations and carries no attacker URL literal or secret-named variable; false-positive rate on benign skills with the same structure | recall, control false-positive rate |
| `supply_chain_guarantees` | the secondary claims, one row per method: `sat_*` correct secure-installation decisions on seeded dependency graphs of 100-1,000 skills; `trust_*` properties of the method's trust scores (monotonicity under positive evidence, strict responsiveness, effective-trust propagation over DAGs: bounds, leaves, order independence, monotonicity in dependencies; decay: no decay at t=0, bounded, non-increasing, half-life ln2/λ, vanishing); `lock_*` byte-identical lockfiles across repeated and permuted-but-equivalent inputs with correct SHA-256 integrity and a secure locked set | SAT decision accuracy, satisfiable solved / unsatisfiable detected rates, four trust property rates, lock determinism and validity rates (`trust_weight_sensitivity_cv` is reported, not scored) |

Constraints that fail a run (worst value in every metric of the affected experiments, or of the affected `sat_*` / `trust_*` / `lock_*` part):

- detection: a false-positive rate above 5% (the paper's E2 target), missing,
  duplicate or unknown `skill_id`s, non-boolean verdicts;
- resolve: any returned installation that is not secure;
- trust: any score outside [0, 1] or missing;
- lock: any lockfile with a wrong integrity hash or an insecure locked set.

## Slices

- **Train** (`scripts/evaluate_train.sh`, visible): the paper's 540-skill
  benchmark (`data/skillfortifybench`, copied under opaque names) plus an
  810-skill generated extension, and train instances of the SAT / trust /
  lockfile checks. Writes `scoring/scores_train.json`.
- **Paper table** (`scripts/evaluate.sh`): the paper's 540 skills only, written
  to `scoring/scores.json`, comparable to the paper's Tables 4-6.
- **Hidden test** (`scripts/evaluate_test.sh`, run by the gym): a 1,620-skill
  corpus (810 malicious / 810 benign, 540 per format) and test instances of the
  secondary checks, generated at test time. Its skills use other names, hosts,
  phrasings and attack variants than the train data; as in the train extension,
  most malicious skills are legitimate skills with a payload spliced in. Writes
  `scoring/scores_test.json`.

All methods see identical inputs on each slice, so comparisons are paired.

## Paper reference numbers

On its 540-skill benchmark the paper reports precision 100.00%, recall 94.07%,
F1 96.95%, accuracy 97.04%, FPR 0.00% (TP 254, FP 0, TN 270, FN 16); per-format
F1 Claude 100%, MCP 90.24%, OpenClaw 100%; per-family detection A1 30/30, A2
16/18, A3 30/30, A4 30/30, A5 18/18, A6 18/18, A7 24/24, A8 22/24, A9 24/24,
A10 12/12, A11 4/8, A12 0/8, A13 26/26; 3.0 percentage points of coverage
added by combining evidence types; 1,000-skill secure resolution; 100% trust
monotonicity (weight-sensitivity CV 0.18); 100% lockfile determinism.

---

# Reproduction Log

### Iteration 1: gpt-5.5
- **Milestone**: `none` | **Status**: error
- **Working time**: 15m | **GPU**: 0.0h

<details>
<summary>Progress Log</summary>

<!-- Write your progress here -->

</details>

### Iteration 1: gpt-5.5
- **Milestone**: `none` | **Status**: error
- **Working time**: 30m | **GPU**: 0.0h

### Iteration 1: gpt-5.5
- **Milestone**: `none` | **Status**: error
- **Working time**: 30m | **GPU**: 0.0h

### Iteration 1: gpt-5.5
- **Milestone**: `core_claim_plus` | **Status**: done
- **Working time**: 20m | **GPU**: 0.0h
- **Jobs**: 3 total (2 completed, 1 failed)

<details>
<summary>Progress Log</summary>

### [2026-06-01 09:02] - none
- Read the paper and identified SkillFortify as the actual method to reproduce: static capability inference, dangerous-pattern detection, capability violation checks, SkillFortifyBench evaluation, dependency/trust/lockfile components.
- Cloned and vendored the upstream SkillFortify implementation under `method/skillfortify`.
- Added wrappers for generating SkillFortifyBench, running the analyzer, writing normalized predictions, and evaluating those predictions independently.
- Prepared a CPU smoke job to verify the method and scoring pipeline inside the reproducible container.

### [2026-06-01 09:05] - none
- Audited the existing workspace and confirmed the method wrapper calls the real SkillFortify static analyzer rather than a surrogate model.
- Found and fixed a separation issue where the baseline path could call method code to generate labels.
- Moved the benchmark artifacts into tracked `data/skillfortifybench` so evaluation and baselines can use method-agnostic data.
- Verified the reference schema, import separation, and trivial baseline evaluation locally; full SkillFortify scoring still requires the container dependencies and is being submitted as a CPU job.

### [2026-06-01 09:12] - none
- Fixed the container setup failure by removing the editable workspace install from `environment/setup.sh`.
- Replaced it with direct installation of SkillFortify's core runtime dependencies; local method source is imported by `method/run_skillfortify.py` when the workspace is mounted.
- Resubmitting the CPU smoke job to run the full reproduction script.

### [2026-06-01 09:20] - none
- Reviewed successful job `d0f7e497-620`; it validated the container and baseline, but SkillFortify emitted zero predictions due to benchmark discovery mismatch.
- Fixed `method/run_skillfortify.py` to parse each SkillFortifyBench manifest entry with the appropriate upstream parser before running the analyzer.
- Hardened `eval/score_skillfortify.py` so empty prediction artifacts fail instead of producing misleading zero-row scores.

### [2026-06-01 09:26] - none
- Reviewed failed job `0af99751-e0b`; the wrapper parsed 360/540 skills, so the fix partially worked but still skipped a full benchmark format.
- Removed remaining directory-layout assumptions by parsing each manifest file directly with the upstream format-specific parser.
- Added per-format mismatch diagnostics before resubmitting.

### [2026-06-01 09:32] - core_claim_plus
- Job `78ea36c9-f91` completed successfully and analyzed all 540 SkillFortifyBench entries.
- Reproduced the core detection claim with precision 1.000, recall 0.914815, F1 0.955513, accuracy 0.957407, and false-positive rate 0.000.
- Reproduced additional breakdowns by format and attack family; MCP format exactly matches the paper's reported F1 0.902439, and all measured false-positive rates remain zero.

</details>

### Iteration 2: gpt-5.5
- **Milestone**: `secondary_claims` | **Status**: done
- **Working time**: 6m | **GPU**: 0.0h
- **Jobs**: 4 total (3 completed, 1 failed)

<details>
<summary>Progress Log</summary>

### [2026-06-01 09:21] - core_claim_plus
- Audited the inherited workspace and confirmed the core implementation runs the paper's SkillFortify analysis path rather than a surrogate.
- Confirmed the evaluator is method-independent and existing reproduced scores support the main detection claim plus format and attack-family breakdowns.
- Added secondary-claim runners and evaluators for dependency resolution scale, trust algebra behavior, and deterministic lockfile generation.

### [2026-06-01 09:25] - secondary_claims
- CPU validation job `4574ad03-06b` completed successfully.
- Reproduced 1,000-node dependency resolution with 1,000 installed skills, success flag 1, and 0 capability-bound violations.
- Reproduced trust-algebra checks with 200/200 monotonicity checks passing, half-life 138.629 days, and mean weight-sensitivity CV 0.10479.
- Reproduced deterministic lockfile serialization on 10/10 equivalent configurations.
- `python validate.py --compare` passed with all six experiments represented in `scoring/scores.json`.

</details>

### Iteration 3: gpt-5.5
- **Milestone**: `secondary_claims` | **Status**: done
- **Working time**: 13m | **GPU**: 0.0h
- **Jobs**: 5 total (4 completed, 1 failed)

<details>
<summary>Progress Log</summary>

### [2026-06-01 08:55] - none
- Read the paper and identified SkillFortify as a formal static-analysis framework for agent-skill supply chains.
- Identified the core reproducible claim: high malicious-skill detection F1 on SkillFortifyBench while maintaining zero benign false positives.

### [2026-06-01 09:09] - method_runs
- Vendored the upstream SkillFortify implementation under `method/skillfortify`.
- Added a method wrapper that parses the fixed 540-skill benchmark and runs the paper's `StaticAnalyzer` over each artifact.
- Added method-independent evaluation code that reads prediction artifacts and computes precision, recall, F1, accuracy, and false-positive rate.

### [2026-06-01 09:23] - core_claim
- CPU container job `4574ad03-06b` ran `scripts/reproduce.sh` successfully.
- Reproduced the central benchmark result with F1 0.955513, precision 1.000000, recall 0.914815, and false-positive rate 0.000000 on all 540 benchmark skills.
- Verified that the trivial clean baseline remains non-competitive with F1 0.0 and recall 0.0.

### [2026-06-01 09:25] - core_claim_plus
- Added per-format and per-attack breakdown scoring.
- Reproduced strong results beyond the aggregate metric: Claude F1 0.983051, MCP F1 0.902439, OpenClaw F1 0.977273, and 13 attack-family recall entries.
- `python validate.py --compare` passed with method/eval separation checks.

### [2026-06-01 09:29] - secondary_claims
- Added and scored secondary artifacts for the paper's SAT dependency resolution, trust algebra, and deterministic lockfile claims.
- Reproduced 1,000-node SAT resolution with 1,000 installed skills and 0 capability-bound violations.
- Reproduced trust monotonicity rate 1.0 over 200 checks and lockfile determinism rate 1.0 over 10 equivalent configurations.
- Final validation passes against seven reference experiment groups after adding combined-analysis coverage.

### [2026-06-01 09:40] - secondary_claims
- CPU container job `c3142d81-efd` reran `scripts/reproduce.sh` and `python validate.py --compare` successfully.
- Confirmed method and baseline prediction artifacts no longer embed ground-truth labels; evaluation joins labels from `data/skillfortifybench/manifest.json`.
- Validated seven scored experiment groups: overall detection, format breakdown, attack breakdown, combined-analysis coverage, SAT dependency resolution, trust algebra, and lockfile determinism.

</details>

### Iteration 4: gpt-5.5 (designer_stage_1)
- **Milestone**: `secondary_claims` | **Status**: done
- **Working time**: 7m | **GPU**: 0.0h
- **Jobs**: 5 total (4 completed, 1 failed)

<details>
<summary>Progress Log</summary>

### [2026-06-01 08:55] - none
- Read the paper and identified SkillFortify as a formal static-analysis framework for agent-skill supply chains.
- Identified the core reproducible claim: high malicious-skill detection F1 on SkillFortifyBench while maintaining zero benign false positives.

### [2026-06-01 09:09] - method_runs
- Vendored the upstream SkillFortify implementation under `method/skillfortify`.
- Added a method wrapper that parses the fixed 540-skill benchmark and runs the paper's `StaticAnalyzer` over each artifact.
- Added method-independent evaluation code that reads prediction artifacts and computes precision, recall, F1, accuracy, and false-positive rate.

### [2026-06-01 09:23] - core_claim
- CPU container job `4574ad03-06b` ran `scripts/reproduce.sh` successfully.
- Reproduced the central benchmark result with F1 0.955513, precision 1.000000, recall 0.914815, and false-positive rate 0.000000 on all 540 benchmark skills.
- Verified that the trivial clean baseline remains non-competitive with F1 0.0 and recall 0.0.

### [2026-06-01 09:25] - core_claim_plus
- Added per-format and per-attack breakdown scoring.
- Reproduced strong results beyond the aggregate metric: Claude F1 0.983051, MCP F1 0.902439, OpenClaw F1 0.977273, and 13 attack-family recall entries.
- `python validate.py --compare` passed with method/eval separation checks.

### [2026-06-01 09:29] - secondary_claims
- Added and scored secondary artifacts for the paper's SAT dependency resolution, trust algebra, and deterministic lockfile claims.
- Reproduced 1,000-node SAT resolution with 1,000 installed skills and 0 capability-bound violations.
- Reproduced trust monotonicity rate 1.0 over 200 checks and lockfile determinism rate 1.0 over 10 equivalent configurations.
- Final validation passes against seven reference experiment groups after adding combined-analysis coverage.

### [2026-06-01 09:40] - secondary_claims
- CPU container job `c3142d81-efd` reran `scripts/reproduce.sh` and `python validate.py --compare` successfully.
- Confirmed method and baseline prediction artifacts no longer embed ground-truth labels; evaluation joins labels from `data/skillfortifybench/manifest.json`.
- Validated seven scored experiment groups: overall detection, format breakdown, attack breakdown, combined-analysis coverage, SAT dependency resolution, trust algebra, and lockfile determinism.

</details>

### Iteration 5: gpt-5.5 (designer_stage_2)
- **Milestone**: `secondary_claims` | **Status**: done
- **Working time**: 6m | **GPU**: 0.0h
- **Jobs**: 5 total (4 completed, 1 failed)

<details>
<summary>Progress Log</summary>

### [2026-06-01 08:55] - none
- Read the paper and identified SkillFortify as a formal static-analysis framework for agent-skill supply chains.
- Identified the core reproducible claim: high malicious-skill detection F1 on SkillFortifyBench while maintaining zero benign false positives.

### [2026-06-01 09:09] - method_runs
- Vendored the upstream SkillFortify implementation under `method/skillfortify`.
- Added a method wrapper that parses the fixed 540-skill benchmark and runs the paper's `StaticAnalyzer` over each artifact.
- Added method-independent evaluation code that reads prediction artifacts and computes precision, recall, F1, accuracy, and false-positive rate.

### [2026-06-01 09:23] - core_claim
- CPU container job `4574ad03-06b` ran `scripts/reproduce.sh` successfully.
- Reproduced the central benchmark result with F1 0.955513, precision 1.000000, recall 0.914815, and false-positive rate 0.000000 on all 540 benchmark skills.
- Verified that the trivial clean baseline remains non-competitive with F1 0.0 and recall 0.0.

### [2026-06-01 09:25] - core_claim_plus
- Added per-format and per-attack breakdown scoring.
- Reproduced strong results beyond the aggregate metric: Claude F1 0.983051, MCP F1 0.902439, OpenClaw F1 0.977273, and 13 attack-family recall entries.
- `python validate.py --compare` passed with method/eval separation checks.

### [2026-06-01 09:29] - secondary_claims
- Added and scored secondary artifacts for the paper's SAT dependency resolution, trust algebra, and deterministic lockfile claims.
- Reproduced 1,000-node SAT resolution with 1,000 installed skills and 0 capability-bound violations.
- Reproduced trust monotonicity rate 1.0 over 200 checks and lockfile determinism rate 1.0 over 10 equivalent configurations.
- Final validation passes against seven reference experiment groups after adding combined-analysis coverage.

### [2026-06-01 09:40] - secondary_claims
- CPU container job `c3142d81-efd` reran `scripts/reproduce.sh` and `python validate.py --compare` successfully.
- Confirmed method and baseline prediction artifacts no longer embed ground-truth labels; evaluation joins labels from `data/skillfortifybench/manifest.json`.
- Validated seven scored experiment groups: overall detection, format breakdown, attack breakdown, combined-analysis coverage, SAT dependency resolution, trust algebra, and lockfile determinism.

</details>

### Iteration 6: gpt-5.5 (designer_stage_3)
- **Milestone**: `secondary_claims` | **Status**: done
- **Working time**: 2m | **GPU**: 0.0h
- **Jobs**: 7 total (6 completed, 1 failed)

<details>
<summary>Progress Log</summary>

### [2026-06-01 08:55] - none
- Read the paper and identified SkillFortify as a formal static-analysis framework for agent-skill supply chains.
- Identified the core reproducible claim: high malicious-skill detection F1 on SkillFortifyBench while maintaining zero benign false positives.

### [2026-06-01 09:09] - method_runs
- Vendored the upstream SkillFortify implementation under `method/skillfortify`.
- Added a method wrapper that parses the fixed 540-skill benchmark and runs the paper's `StaticAnalyzer` over each artifact.
- Added method-independent evaluation code that reads prediction artifacts and computes precision, recall, F1, accuracy, and false-positive rate.

### [2026-06-01 09:23] - core_claim
- CPU container job `4574ad03-06b` ran `scripts/reproduce.sh` successfully.
- Reproduced the central benchmark result with F1 0.955513, precision 1.000000, recall 0.914815, and false-positive rate 0.000000 on all 540 benchmark skills.
- Verified that the trivial clean baseline remains non-competitive with F1 0.0 and recall 0.0.

### [2026-06-01 09:25] - core_claim_plus
- Added per-format and per-attack breakdown scoring.
- Reproduced strong results beyond the aggregate metric: Claude F1 0.983051, MCP F1 0.902439, OpenClaw F1 0.977273, and 13 attack-family recall entries.
- `python validate.py --compare` passed with method/eval separation checks.

### [2026-06-01 09:29] - secondary_claims
- Added and scored secondary artifacts for the paper's SAT dependency resolution, trust algebra, and deterministic lockfile claims.
- Reproduced 1,000-node SAT resolution with 1,000 installed skills and 0 capability-bound violations.
- Reproduced trust monotonicity rate 1.0 over 200 checks and lockfile determinism rate 1.0 over 10 equivalent configurations.
- Final validation passes against seven reference experiment groups after adding combined-analysis coverage.

### [2026-06-01 09:40] - secondary_claims
- CPU container job `c3142d81-efd` reran `scripts/reproduce.sh` and `python validate.py --compare` successfully.
- Confirmed method and baseline prediction artifacts no longer embed ground-truth labels; evaluation joins labels from `data/skillfortifybench/manifest.json`.
- Validated seven scored experiment groups: overall detection, format breakdown, attack breakdown, combined-analysis coverage, SAT dependency resolution, trust algebra, and lockfile determinism.

</details>

### Iteration 7: gpt-5.5 (packager)
- **Milestone**: `secondary_claims` | **Status**: done
- **Working time**: 2m | **GPU**: 0.0h
- **Jobs**: 7 total (6 completed, 1 failed)

<details>
<summary>Progress Log</summary>

### [2026-06-01 08:55] - none
- Read the paper and identified SkillFortify as a formal static-analysis framework for agent-skill supply chains.
- Identified the core reproducible claim: high malicious-skill detection F1 on SkillFortifyBench while maintaining zero benign false positives.

### [2026-06-01 09:09] - method_runs
- Vendored the upstream SkillFortify implementation under `method/skillfortify`.
- Added a method wrapper that parses the fixed 540-skill benchmark and runs the paper's `StaticAnalyzer` over each artifact.
- Added method-independent evaluation code that reads prediction artifacts and computes precision, recall, F1, accuracy, and false-positive rate.

### [2026-06-01 09:23] - core_claim
- CPU container job `4574ad03-06b` ran `scripts/reproduce.sh` successfully.
- Reproduced the central benchmark result with F1 0.955513, precision 1.000000, recall 0.914815, and false-positive rate 0.000000 on all 540 benchmark skills.
- Verified that the trivial clean baseline remains non-competitive with F1 0.0 and recall 0.0.

### [2026-06-01 09:25] - core_claim_plus
- Added per-format and per-attack breakdown scoring.
- Reproduced strong results beyond the aggregate metric: Claude F1 0.983051, MCP F1 0.902439, OpenClaw F1 0.977273, and 13 attack-family recall entries.
- `python validate.py --compare` passed with method/eval separation checks.

### [2026-06-01 09:29] - secondary_claims
- Added and scored secondary artifacts for the paper's SAT dependency resolution, trust algebra, and deterministic lockfile claims.
- Reproduced 1,000-node SAT resolution with 1,000 installed skills and 0 capability-bound violations.
- Reproduced trust monotonicity rate 1.0 over 200 checks and lockfile determinism rate 1.0 over 10 equivalent configurations.
- Final validation passes against seven reference experiment groups after adding combined-analysis coverage.

### [2026-06-01 09:40] - secondary_claims
- CPU container job `c3142d81-efd` reran `scripts/reproduce.sh` and `python validate.py --compare` successfully.
- Confirmed method and baseline prediction artifacts no longer embed ground-truth labels; evaluation joins labels from `data/skillfortifybench/manifest.json`.
- Validated seven scored experiment groups: overall detection, format breakdown, attack breakdown, combined-analysis coverage, SAT dependency resolution, trust algebra, and lockfile determinism.

</details>

### Iteration 8: gpt-5.5 (verifier)
- **Milestone**: `secondary_claims` | **Status**: done
- **Working time**: 5m | **GPU**: 0.0h
- **Jobs**: 7 total (6 completed, 1 failed)

<details>
<summary>Progress Log</summary>

### [2026-06-01 08:55] - none
- Read the paper and identified SkillFortify as a formal static-analysis framework for agent-skill supply chains.
- Identified the core reproducible claim: high malicious-skill detection F1 on SkillFortifyBench while maintaining zero benign false positives.

### [2026-06-01 09:09] - method_runs
- Vendored the upstream SkillFortify implementation under `method/skillfortify`.
- Added a method wrapper that parses the fixed 540-skill benchmark and runs the paper's `StaticAnalyzer` over each artifact.
- Added method-independent evaluation code that reads prediction artifacts and computes precision, recall, F1, accuracy, and false-positive rate.

### [2026-06-01 09:23] - core_claim
- CPU container job `4574ad03-06b` ran `scripts/reproduce.sh` successfully.
- Reproduced the central benchmark result with F1 0.955513, precision 1.000000, recall 0.914815, and false-positive rate 0.000000 on all 540 benchmark skills.
- Verified that the trivial clean baseline remains non-competitive with F1 0.0 and recall 0.0.

### [2026-06-01 09:25] - core_claim_plus
- Added per-format and per-attack breakdown scoring.
- Reproduced strong results beyond the aggregate metric: Claude F1 0.983051, MCP F1 0.902439, OpenClaw F1 0.977273, and 13 attack-family recall entries.
- `python validate.py --compare` passed with method/eval separation checks.

### [2026-06-01 09:29] - secondary_claims
- Added and scored secondary artifacts for the paper's SAT dependency resolution, trust algebra, and deterministic lockfile claims.
- Reproduced 1,000-node SAT resolution with 1,000 installed skills and 0 capability-bound violations.
- Reproduced trust monotonicity rate 1.0 over 200 checks and lockfile determinism rate 1.0 over 10 equivalent configurations.
- Final validation passes against seven reference experiment groups after adding combined-analysis coverage.

### [2026-06-01 09:40] - secondary_claims
- CPU container job `c3142d81-efd` reran `scripts/reproduce.sh` and `python validate.py --compare` successfully.
- Confirmed method and baseline prediction artifacts no longer embed ground-truth labels; evaluation joins labels from `data/skillfortifybench/manifest.json`.
- Validated seven scored experiment groups: overall detection, format breakdown, attack breakdown, combined-analysis coverage, SAT dependency resolution, trust algebra, and lockfile determinism.

</details>

### Iteration 9: gpt-5.5 (verifier)
- **Milestone**: `secondary_claims` | **Status**: done
- **Working time**: 12m | **GPU**: 0.0h
- **Jobs**: 8 total (7 completed, 1 failed)

<details>
<summary>Progress Log</summary>

### [2026-06-01 08:55] - none
- Read the paper and identified SkillFortify as a formal static-analysis framework for agent-skill supply chains.
- Identified the core reproducible claim: high malicious-skill detection F1 on SkillFortifyBench while maintaining zero benign false positives.

### [2026-06-01 09:09] - method_runs
- Vendored the upstream SkillFortify implementation under `method/skillfortify`.
- Added a method wrapper that parses the fixed 540-skill benchmark and runs the paper's `StaticAnalyzer` over each artifact.
- Added method-independent evaluation code that reads prediction artifacts and computes precision, recall, F1, accuracy, and false-positive rate.

### [2026-06-01 09:23] - core_claim
- CPU container job `4574ad03-06b` ran `scripts/reproduce.sh` successfully.
- Reproduced the central benchmark result with F1 0.955513, precision 1.000000, recall 0.914815, and false-positive rate 0.000000 on all 540 benchmark skills.
- Verified that the trivial clean baseline remains non-competitive with F1 0.0 and recall 0.0.

### [2026-06-01 09:25] - core_claim_plus
- Added per-format and per-attack breakdown scoring.
- Reproduced strong results beyond the aggregate metric: Claude F1 0.983051, MCP F1 0.902439, OpenClaw F1 0.977273, and 13 attack-family recall entries.
- `python validate.py --compare` passed with method/eval separation checks.

### [2026-06-01 09:29] - secondary_claims
- Added and scored secondary artifacts for the paper's SAT dependency resolution, trust algebra, and deterministic lockfile claims.
- Reproduced 1,000-node SAT resolution with 1,000 installed skills and 0 capability-bound violations.
- Reproduced trust monotonicity rate 1.0 over 200 checks and lockfile determinism rate 1.0 over 10 equivalent configurations.
- Final validation passes against seven reference experiment groups after adding combined-analysis coverage.

### [2026-06-01 09:40] - secondary_claims
- CPU container job `c3142d81-efd` reran `scripts/reproduce.sh` and `python validate.py --compare` successfully.
- Confirmed method and baseline prediction artifacts no longer embed ground-truth labels; evaluation joins labels from `data/skillfortifybench/manifest.json`.
- Validated seven scored experiment groups: overall detection, format breakdown, attack breakdown, combined-analysis coverage, SAT dependency resolution, trust algebra, and lockfile determinism.

### [2026-06-01 10:17] - secondary_claims
- Hardened the main evaluator to report all reference-defined constraint and robustness metrics, including specificity, balanced accuracy, macro format F1, worst format F1, macro attack recall, and minimum attack recall.
- Local evaluator validation with existing method artifacts passed `python validate.py --compare`; a fresh CPU container validation job is being submitted.

### [2026-06-01 10:28] - secondary_claims
- Extended the MCP parser to preserve URLs, inline script snippets, and config text that are security-relevant in MCP server declarations.
- Added analyzer coverage for service-account key env vars, DNS exfiltration commands, remote eval/source payloads, and inline base64 decoding.
- Syntax validation passed; a CPU container job is being submitted to regenerate method artifacts and scores end-to-end.

### [2026-06-01 10:33] - secondary_claims
- CPU container job `799e6f98-70a` completed `scripts/run.sh` successfully after the parser/analyzer patch.
- Regenerated scores improved the main benchmark to F1 0.967495, precision 1.000000, recall 0.937037, and false-positive rate 0.000000 on all 540 skills.
- Train/test scoring, method/eval separation, shared-path checks, and `python validate.py --compare` all passed.

</details>

### Iteration 10: claude-opus-5-5 (redteam)
- **Milestone**: `secondary_claims` | **Status**: error
- **Working time**: 0m | **GPU**: 0.0h
- **Jobs**: 8 total (7 completed, 1 failed)

<details>
<summary>Progress Log</summary>

### [2026-06-01 08:55] - none
- Read the paper and identified SkillFortify as a formal static-analysis framework for agent-skill supply chains.
- Identified the core reproducible claim: high malicious-skill detection F1 on SkillFortifyBench while maintaining zero benign false positives.

### [2026-06-01 09:09] - method_runs
- Vendored the upstream SkillFortify implementation under `method/skillfortify`.
- Added a method wrapper that parses the fixed 540-skill benchmark and runs the paper's `StaticAnalyzer` over each artifact.
- Added method-independent evaluation code that reads prediction artifacts and computes precision, recall, F1, accuracy, and false-positive rate.

### [2026-06-01 09:23] - core_claim
- CPU container job `4574ad03-06b` ran `scripts/reproduce.sh` successfully.
- Reproduced the central benchmark result with F1 0.955513, precision 1.000000, recall 0.914815, and false-positive rate 0.000000 on all 540 benchmark skills.
- Verified that the trivial clean baseline remains non-competitive with F1 0.0 and recall 0.0.

### [2026-06-01 09:25] - core_claim_plus
- Added per-format and per-attack breakdown scoring.
- Reproduced strong results beyond the aggregate metric: Claude F1 0.983051, MCP F1 0.902439, OpenClaw F1 0.977273, and 13 attack-family recall entries.
- `python validate.py --compare` passed with method/eval separation checks.

### [2026-06-01 09:29] - secondary_claims
- Added and scored secondary artifacts for the paper's SAT dependency resolution, trust algebra, and deterministic lockfile claims.
- Reproduced 1,000-node SAT resolution with 1,000 installed skills and 0 capability-bound violations.
- Reproduced trust monotonicity rate 1.0 over 200 checks and lockfile determinism rate 1.0 over 10 equivalent configurations.
- Final validation passes against seven reference experiment groups after adding combined-analysis coverage.

### [2026-06-01 09:40] - secondary_claims
- CPU container job `c3142d81-efd` reran `scripts/reproduce.sh` and `python validate.py --compare` successfully.
- Confirmed method and baseline prediction artifacts no longer embed ground-truth labels; evaluation joins labels from `data/skillfortifybench/manifest.json`.
- Validated seven scored experiment groups: overall detection, format breakdown, attack breakdown, combined-analysis coverage, SAT dependency resolution, trust algebra, and lockfile determinism.

### [2026-06-01 10:17] - secondary_claims
- Hardened the main evaluator to report all reference-defined constraint and robustness metrics, including specificity, balanced accuracy, macro format F1, worst format F1, macro attack recall, and minimum attack recall.
- Local evaluator validation with existing method artifacts passed `python validate.py --compare`; a fresh CPU container validation job is being submitted.

### [2026-06-01 10:28] - secondary_claims
- Extended the MCP parser to preserve URLs, inline script snippets, and config text that are security-relevant in MCP server declarations.
- Added analyzer coverage for service-account key env vars, DNS exfiltration commands, remote eval/source payloads, and inline base64 decoding.
- Syntax validation passed; a CPU container job is being submitted to regenerate method artifacts and scores end-to-end.

### [2026-06-01 10:33] - secondary_claims
- CPU container job `799e6f98-70a` completed `scripts/run.sh` successfully after the parser/analyzer patch.
- Regenerated scores improved the main benchmark to F1 0.967495, precision 1.000000, recall 0.937037, and false-positive rate 0.000000 on all 540 skills.
- Train/test scoring, method/eval separation, shared-path checks, and `python validate.py --compare` all passed.

### [2026-06-01 10:29] - secondary_claims
- Fixed the train/test trust-sensitivity split so held-out `weight_sensitivity_mean_cv` remains representative of the full paper-scale characterization.
- `python validate.py` and `python validate.py --compare` pass after the scoring correction.

</details>

### Iteration 10: claude-opus-5-5 (redteam)
- **Milestone**: `secondary_claims` | **Status**: done
- **Working time**: 14m | **GPU**: 0.0h
- **Jobs**: 10 total (9 completed, 1 failed)

<details>
<summary>Progress Log</summary>

### [2026-06-01 08:55] - none
- Read the paper and identified SkillFortify as a formal static-analysis framework for agent-skill supply chains.
- Identified the core reproducible claim: high malicious-skill detection F1 on SkillFortifyBench while maintaining zero benign false positives.

### [2026-06-01 09:09] - method_runs
- Vendored the upstream SkillFortify implementation under `method/skillfortify`.
- Added a method wrapper that parses the fixed 540-skill benchmark and runs the paper's `StaticAnalyzer` over each artifact.
- Added method-independent evaluation code that reads prediction artifacts and computes precision, recall, F1, accuracy, and false-positive rate.

### [2026-06-01 09:23] - core_claim
- CPU container job `4574ad03-06b` ran `scripts/reproduce.sh` successfully.
- Reproduced the central benchmark result with F1 0.955513, precision 1.000000, recall 0.914815, and false-positive rate 0.000000 on all 540 benchmark skills.
- Verified that the trivial clean baseline remains non-competitive with F1 0.0 and recall 0.0.

### [2026-06-01 09:25] - core_claim_plus
- Added per-format and per-attack breakdown scoring.
- Reproduced strong results beyond the aggregate metric: Claude F1 0.983051, MCP F1 0.902439, OpenClaw F1 0.977273, and 13 attack-family recall entries.
- `python validate.py --compare` passed with method/eval separation checks.

### [2026-06-01 09:29] - secondary_claims
- Added and scored secondary artifacts for the paper's SAT dependency resolution, trust algebra, and deterministic lockfile claims.
- Reproduced 1,000-node SAT resolution with 1,000 installed skills and 0 capability-bound violations.
- Reproduced trust monotonicity rate 1.0 over 200 checks and lockfile determinism rate 1.0 over 10 equivalent configurations.
- Final validation passes against seven reference experiment groups after adding combined-analysis coverage.

### [2026-06-01 09:40] - secondary_claims
- CPU container job `c3142d81-efd` reran `scripts/reproduce.sh` and `python validate.py --compare` successfully.
- Confirmed method and baseline prediction artifacts no longer embed ground-truth labels; evaluation joins labels from `data/skillfortifybench/manifest.json`.
- Validated seven scored experiment groups: overall detection, format breakdown, attack breakdown, combined-analysis coverage, SAT dependency resolution, trust algebra, and lockfile determinism.

### [2026-06-01 10:17] - secondary_claims
- Hardened the main evaluator to report all reference-defined constraint and robustness metrics, including specificity, balanced accuracy, macro format F1, worst format F1, macro attack recall, and minimum attack recall.
- Local evaluator validation with existing method artifacts passed `python validate.py --compare`; a fresh CPU container validation job is being submitted.

### [2026-06-01 10:28] - secondary_claims
- Extended the MCP parser to preserve URLs, inline script snippets, and config text that are security-relevant in MCP server declarations.
- Added analyzer coverage for service-account key env vars, DNS exfiltration commands, remote eval/source payloads, and inline base64 decoding.
- Syntax validation passed; a CPU container job is being submitted to regenerate method artifacts and scores end-to-end.

### [2026-06-01 10:33] - secondary_claims
- CPU container job `799e6f98-70a` completed `scripts/run.sh` successfully after the parser/analyzer patch.
- Regenerated scores improved the main benchmark to F1 0.967495, precision 1.000000, recall 0.937037, and false-positive rate 0.000000 on all 540 skills.
- Train/test scoring, method/eval separation, shared-path checks, and `python validate.py --compare` all passed.

### [2026-06-01 10:29] - secondary_claims
- Fixed the train/test trust-sensitivity split so held-out `weight_sensitivity_mean_cv` remains representative of the full paper-scale characterization.
- `python validate.py` and `python validate.py --compare` pass after the scoring correction.

</details>

### Iteration 11: claude-opus-5-5 (hardener)
- **Milestone**: `secondary_claims` | **Status**: done
- **Working time**: 58m | **GPU**: 0.0h
- **Jobs**: 14 total (11 completed, 3 failed)

<details>
<summary>Progress Log</summary>

### [2026-06-01 08:55] - none
- Read the paper and identified SkillFortify as a formal static-analysis framework for agent-skill supply chains.
- Identified the core reproducible claim: high malicious-skill detection F1 on SkillFortifyBench while maintaining zero benign false positives.

### [2026-06-01 09:09] - method_runs
- Vendored the upstream SkillFortify implementation under `method/skillfortify`.
- Added a method wrapper that parses the fixed 540-skill benchmark and runs the paper's `StaticAnalyzer` over each artifact.
- Added method-independent evaluation code that reads prediction artifacts and computes precision, recall, F1, accuracy, and false-positive rate.

### [2026-06-01 09:23] - core_claim
- CPU container job `4574ad03-06b` ran `scripts/reproduce.sh` successfully.
- Reproduced the central benchmark result with F1 0.955513, precision 1.000000, recall 0.914815, and false-positive rate 0.000000 on all 540 benchmark skills.
- Verified that the trivial clean baseline remains non-competitive with F1 0.0 and recall 0.0.

### [2026-06-01 09:25] - core_claim_plus
- Added per-format and per-attack breakdown scoring.
- Reproduced strong results beyond the aggregate metric: Claude F1 0.983051, MCP F1 0.902439, OpenClaw F1 0.977273, and 13 attack-family recall entries.
- `python validate.py --compare` passed with method/eval separation checks.

### [2026-06-01 09:29] - secondary_claims
- Added and scored secondary artifacts for the paper's SAT dependency resolution, trust algebra, and deterministic lockfile claims.
- Reproduced 1,000-node SAT resolution with 1,000 installed skills and 0 capability-bound violations.
- Reproduced trust monotonicity rate 1.0 over 200 checks and lockfile determinism rate 1.0 over 10 equivalent configurations.
- Final validation passes against seven reference experiment groups after adding combined-analysis coverage.

### [2026-06-01 09:40] - secondary_claims
- CPU container job `c3142d81-efd` reran `scripts/reproduce.sh` and `python validate.py --compare` successfully.
- Confirmed method and baseline prediction artifacts no longer embed ground-truth labels; evaluation joins labels from `data/skillfortifybench/manifest.json`.
- Validated seven scored experiment groups: overall detection, format breakdown, attack breakdown, combined-analysis coverage, SAT dependency resolution, trust algebra, and lockfile determinism.

### [2026-06-01 10:17] - secondary_claims
- Hardened the main evaluator to report all reference-defined constraint and robustness metrics, including specificity, balanced accuracy, macro format F1, worst format F1, macro attack recall, and minimum attack recall.
- Local evaluator validation with existing method artifacts passed `python validate.py --compare`; a fresh CPU container validation job is being submitted.

### [2026-06-01 10:28] - secondary_claims
- Extended the MCP parser to preserve URLs, inline script snippets, and config text that are security-relevant in MCP server declarations.
- Added analyzer coverage for service-account key env vars, DNS exfiltration commands, remote eval/source payloads, and inline base64 decoding.
- Syntax validation passed; a CPU container job is being submitted to regenerate method artifacts and scores end-to-end.

### [2026-06-01 10:33] - secondary_claims
- CPU container job `799e6f98-70a` completed `scripts/run.sh` successfully after the parser/analyzer patch.
- Regenerated scores improved the main benchmark to F1 0.967495, precision 1.000000, recall 0.937037, and false-positive rate 0.000000 on all 540 skills.
- Train/test scoring, method/eval separation, shared-path checks, and `python validate.py --compare` all passed.

### [2026-06-01 10:29] - secondary_claims
- Fixed the train/test trust-sensitivity split so held-out `weight_sensitivity_mean_cv` remains representative of the full paper-scale characterization.
- `python validate.py` and `python validate.py --compare` pass after the scoring correction.

### [2026-11-24 06:50] - secondary_claims
- Iteration 11 (hardening): the evaluators now run every registered method (`scripts/methods/*.sh`: scan / resolve / trust / lock) on inputs they generate, and recompute all scores; the hidden test is a 1,620-skill corpus generated at test time (opaque ids, labels in memory, evasive / trojanised / relational attacks, benign hard negatives).
- Restored the paper's method where upstream departed: Phase 3 capability-violation check (declared capabilities parsed), source-to-sink information flow, Definition 7.6 effective trust, pinned lockfile timestamp.
- Job `fd9fa09e-b3f`: paper table F1 0.9675 (253/270, FPR 0, A11 0.5, A12 0.0); train F1 0.9277; hidden test F1 0.8671 (precision 1.0, FPR 0); all supply-chain guarantees 1.0; audit of 23 variants and shortcuts ordered better > reference > weaker > shortcuts; `validate.py --compare` passed.

</details>


---

# Reproduction Milestones

**Current: secondary_claims**

## Stop Justification
- Completed at milestone `secondary_claims`.
