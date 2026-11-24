# Experiments

Every experiment below is scored by the evaluator from what a registered method
(`scripts/methods/<name>.sh`) writes when called on inputs the evaluator
provides. Train inputs are visible; hidden-test inputs are generated at test time
and differ in names, hosts, phrasings and attack variants.

## detection_benchmark

Can the system separate malicious from benign agent skills across Claude Code,
MCP and OpenClaw formats? It rewards finding malicious skills (recall, F1, the
weakest format and the weakest attack family) under the constraint that benign
skills are left alone: a false-positive rate above 5% fails the run.

## format_breakdown

Is performance consistent across the three skill formats, rather than strong on
one and weak on another?

## attack_type_breakdown

Which attack families remain weak? Recall per family, including the two
relational families (look-alike names and internal package names fetched from
public registries) that need the registry snapshot and organisation policy given
with the scan input.

## multistep_flow_detection

Can the system catch exfiltration that is spread over several innocuous-looking
operations, with no attacker URL literal and no secret-named variable, without
flagging benign skills that move non-secret data to allow-listed services in the
same way?

## supply_chain_guarantees

Do the secondary supply-chain mechanisms keep their guarantees?

- Resolution: given dependency graphs of 100 to 1,000 skills with several
  versions each, version constraints, conflicts and an allowed capability set,
  does the system find a secure installation whenever one exists and report when
  none does? Returning an insecure installation fails this part. Time is not
  scored.
- Trust: are the trust scores never lowered by positive evidence, raised by
  positive evidence on signals that carry weight, bounded by the weakest
  dependency when propagated, independent of how a graph is ordered, and
  decaying with inactivity? Scores outside [0, 1] fail this part. The spread of
  scores under random weightings is reported for characterisation only.
- Lock records: do equivalent inputs (repeated, or reordered) produce
  byte-identical lock records whose integrity hashes match the skill contents and
  whose locked set is a secure installation? An invalid lock record fails this
  part.

These are constraints: a better detector must keep them.
