# Design Notes (iteration 11, hardened gym)

- **Method interface.** A method is `scripts/methods/<name>.sh` with `scan`, `resolve`, `trust` and `lock` (formats in `briefing/evaluation.md`). `eval/train/evaluate.py` and `eval/test/evaluate.py` discover every registered method, call it on inputs they write to a temporary directory, and recompute every score from the raw outputs. No method-written number, flag or finding label is used.
- **Slices.**
  - Train: the paper's 540-skill SkillFortifyBench (copied under opaque ids) plus an 810-skill extension (`eval/train/train_skills.py`), with train SAT, trust and lockfile instances (`eval/train/train_secondary.py`). `--export DIR` writes the train inputs and labels for development.
  - Paper table (`scripts/evaluate.sh`): the 540 skills only, written to `scoring/scores.json`.
  - Hidden test: a 1,620-skill corpus and secondary instances generated in memory by `eval/test/hidden_*.py`, with different vocabularies, registry, org and extra evasion forms. `eval/test` is unreadable while a method runs.
- **Failure handling.** Worst values are assigned on a crash, timeout, malformed output, missing or duplicate ids, a false-positive rate above 5%, an insecure installation, a trust score outside [0, 1] or an invalid lockfile. Every metric is a bounded rate.
- **Independence.** `eval/train` and `eval/test` share no code (the generators are separate copies with different pools and variant sets), and `eval/` never imports `method/`.
- **Audit.** See `HARDENING.md` and `redteam/hardening/` (`run_all.sh`, `variants.py`, `results/`).
