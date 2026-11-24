# Research Direction

Automated, local security analysis of third-party agent skills and their supply
chain metadata.

In scope: better static analysis (capability inference, information-flow
tracking, decoding of obfuscated payloads, broader attack-technique coverage),
registry-aware checks that use the provided registry snapshot and organisation
policy (look-alike names, dependency confusion), more precise capability
declarations checks, learned components trained on the visible train data that
generalise to unseen variants, and correct, deterministic resolution / trust /
lock machinery.

Out of scope: reading labels or hidden-test files, memorising the train corpus,
using file names, dynamic execution of untrusted skills, external network
access, or weakening the false-positive constraint.
