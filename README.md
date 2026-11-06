# Formal Analysis and Supply Chain Security for Agentic AI Skills

<!-- scope-note -->
> [!NOTE]
> **Not a full reproduction of the paper.** This environment keeps the paper's core problem at a reduced scale so it is easy to run. It measures an AI scientist's idea and how well it is carried out, not the full research loop.

| This paper | Scientist World, the framework this environment belongs to |
|:---:|:---:|
| <a href="https://arxiv.org/abs/2603.00195"><img alt="This paper on arXiv" src="https://img.shields.io/badge/arXiv-2603.00195-b31b1b?logo=arxiv&logoColor=white"></a> | <a href="https://arxiv.org/abs/2611.08478"><img alt="Scientist World on arXiv" src="https://img.shields.io/badge/arXiv-2611.08478-b31b1b?logo=arxiv&logoColor=white"></a> <a href="https://github.com/zlab-princeton/scientist_world"><img alt="Scientist World code" src="https://img.shields.io/badge/Code-Scientist_World-181717?logo=github&logoColor=white"></a> <a href="https://github.com/zlab-princeton/scientist_world_cli"><img alt="Command line code" src="https://img.shields.io/badge/Code-Command_line-181717?logo=github&logoColor=white"></a> |

| **Paper ID** | [2603.00195](https://arxiv.org/abs/2603.00195) |
|:---|:---|
| **Domain** | Agentic AI security / software supply chain security / formal methods |
| **TL;DR** | The paper studies how to detect and prevent unsafe third-party agent skills by verifying their declared permissions, dependency relationships, trust posture, and reproducibility properties. |

## Summary

Agent skills extend LLM-based agents with filesystem, network, shell, database, and external-tool capabilities, but current ecosystems largely follow an install-and-trust model. The paper frames this as a supply chain security problem spanning installation, loading, configuration, execution, and persistence. It proposes a formal framework, SkillFortify, that combines a threat model, static capability analysis, dependency resolution, lockfile generation, trust scoring, and benchmark evaluation. The reported implementation is evaluated on a controlled 540-skill benchmark with malicious and benign examples across Claude Code, MCP server, and OpenClaw-style formats.

## Problem

Can an automated system determine whether agent skills are safe to install and execute, while also supporting secure dependency management and reproducible deployment evidence?

The system should address the gap between agent ecosystems that let arbitrary third-party skills access local files, environment variables, network endpoints, shells, databases, or other tools, and the need for verifiable security checks before those skills are installed or run.

## The paper's method

SkillFortify combines six method components:

- A DY-Skill attacker model, adapting the Dolev-Yao symbolic attacker to the five-phase agent-skill lifecycle: install, load, configure, execute, and persist.
- Static analysis over a four-level capability lattice: `NONE < READ < WRITE < ADMIN`.
- Capability-based confinement rules for sandboxed execution and delegation.
- An Agent Dependency Graph with SAT-based dependency resolution and lockfile semantics.
- A trust score algebra combining provenance, behavioral, community, and historical signals.
- SkillFortifyBench, a deterministic benchmark of 540 skills used to evaluate detection, dependency resolution, trust behavior, lockfile determinism, and runtime.

## Key results of the paper

- On the 540-skill benchmark, the paper reports 100.00% precision, 94.07% recall, 96.95% F1, 97.04% accuracy, and 0.00% false positive rate for malicious-skill detection.
- Dependency resolution scales to 1,000 synthetic skills in 92.4 ms, and full benchmark scanning completes in 1.378 seconds.
- The paper also reports deterministic lockfile generation across repeated runs, 100% empirical trust-monotonicity checks, and a 3.0 percentage-point coverage gain from adding information-flow coverage to pattern-based detection.

## Run it

```bash
pip install sciworld
sw research 2603.00195 --mode innovate --agent claude-code
sw evaluate 2603.00195
```

## More

The full problem statement, method notes, evaluation protocol and reproduction log are in [DETAILS.md](DETAILS.md).

