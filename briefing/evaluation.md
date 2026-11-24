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
