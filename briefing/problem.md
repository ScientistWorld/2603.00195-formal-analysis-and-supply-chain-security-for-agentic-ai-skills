# Problem Definition

This benchmark concerns security analysis for third-party skills, tools, or plugins used by LLM-based agents. A candidate system receives agent-skill artifacts and related metadata, then must identify unsafe artifacts and support secure use of skill dependencies without relying on trust in the skill author.

## Research Question

Can an automated system determine whether agent skills are safe to install and execute, while also supporting secure dependency management and reproducible deployment evidence?

The system should address the gap between agent ecosystems that let arbitrary third-party skills access local files, environment variables, network endpoints, shells, databases, or other tools, and the need for verifiable security checks before those skills are installed or run.

## Why It Matters

Agent skills can execute inside privileged developer or enterprise environments. A malicious or over-permissioned skill can steal credentials, exfiltrate files, execute commands, poison state, or compromise transitive dependencies. A useful security benchmark should reward systems that detect malicious behavior while preserving usability for benign skills.

## Success Criteria

A successful solution should:

- Correctly classify malicious and benign skill artifacts across multiple skill formats.
- Maintain a low false positive rate so benign skills are not blocked unnecessarily.
- Detect multiple attack categories, including exfiltration, credential theft, command execution, file tampering, prompt injection, reverse shells, obfuscation, typosquatting-like naming attacks, and dependency-confusion-like namespace attacks.
- Resolve dependencies under version, conflict, and security constraints, or report that no secure installation exists.
- Produce reproducible deployment artifacts, such as deterministic lockfiles or equivalent evidence, so repeated runs on identical inputs yield identical results.
- Provide measurable trust, integrity, or audit evidence for skill installations.
- Run fast enough for developer workflows such as pre-commit checks and CI scans.
