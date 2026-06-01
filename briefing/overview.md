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
