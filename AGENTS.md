# AGENTS.md — SPIF

SPIF (Semantic Provenance Inference Format) is an open binary format for carrying signed, tamper-evident provenance across models, tools, agents, and organizational boundaries: what produced an output, whether it changed, and proof that can be checked locally with no network verification service. The specification lives in `docs/SPEC.md` (v1.4 active; see also `draft-ietf-spif-00.md`). License: Apache-2.0. (Source: README.md.)

## Layout

- `spif-py/` — the Python package and CLI (`spif` command), with its tests under `spif-py/tests/`.
- `spif-rust/` — the Rust engine.
- `docs/` — spec, roadmap, benchmarks and upgrade plan. `examples/` holds valid, tampered, and corrupted fixtures; `vectors/` and `verify/` hold test vectors and verification material; `benchmarks/` the benchmark suite.

## Run / test

- Python: `cd spif-py && pip install -e ".[dev]"`, then `spif --help`. Fixture checks from the README: `PYTHONPATH=spif-py python3 -m spif.cli validate examples/fixtures/sample_valid.spif` and the same path with `verify`.
- Rust: `cd spif-rust && cargo build --release && cargo test`.
- CI (GitHub Actions) includes the Rust test workflow, CodeQL, OpenSSF Scorecard, and semgrep; see `.github/workflows/`. Contribution conventions are in `CONTRIBUTING.md`.

## Standing rules

- Never push to main or deploy without Jim's explicit word for that action.
- **Pre-merge supersession & coherence review:** mergeability (clean merge + green CI) is necessary, never sufficient. Before merging any branch or PR, check the candidate against current main and parallel work from other sessions/platforms: no duplication of what main already does, no superseded approach (when two implementations solve the same problem, the better one wins and the other closes as superseded), no obsolescence from intervening changes, coherence with the codebase's established direction, and net positive value. Branches are candidates competing on merit, not a queue drained in order of mergeability.
- This is a starter document, created Dec 3, 2026. Grow it as SPIF's real conventions get recorded; replace anything here that the project itself contradicts.
