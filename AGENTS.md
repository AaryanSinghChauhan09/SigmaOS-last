# AGENTS.md — SigmaOS-last

## Build & Test

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

## Rules

- No unsafe code (`#![forbid(unsafe_code)]`).
- No hardcoded secrets — env vars or secret manager only.
- GPL-3.0-or-later. SigmaOS identity only.
- Single `main` branch; tests follow AAA pattern.
- Component manifest: `COMPONENT.toml`. Interconnect: `tools-sigmaos.sh`.
- NO DEMO & NO STUB — real working code only.
- Fidelity target: byte-identical observable behaviour vs the reference
  `last` tool where applicable.

## Component notes

- `last(1)`-compatible utmp/wtmp session listing: EOF-anchored backwards
  384-byte record scan, ut_type coercion heuristics, ulist
  login/logout pairing, phantom-session detection via
  `/proc/<pid>/loginuid` and `/dev/<line>` ownership.
- Option surface: `-x/-a/-R/-w/-F/-i/-d/-n/-N/--time-format/-f/-s/-t/-p`,
  long options, `lastb` argv[0] mode, operand user/tty filters.
- libc-dependent semantics (localtime/mktime/strptime, getnameinfo,
  getpwnam, clock_gettime) are isolated in `src/ffi.rs` — the only
  module containing `unsafe`, matching the sibling OS-interface
  components' justification.
- Fidelity target: byte-identical observable behaviour vs the
  reference `last` tool where applicable (verified by differential
  testing on synthetic and real wtmp corpora).

## Repository Skill

- Read `.agents/skills/sigmaos-last-maintenance/SKILL.md` before changing code, tests, manifests, or documentation.
- Also load `~/.agents/skills/sigmaos-universal-component-maintenance/SKILL.md` (universal rules for all SigmaOS repos).
- Also load `~/.agents/skills/sigmaos-engineering-principles-extended/SKILL.md` (domain-specific rules).
- Also load `.agents/skills/sigmaos-debian-mint-parity/SKILL.md`, `.agents/skills/sigmaos-testing-and-verification/SKILL.md`, and `.agents/skills/sigmaos-docs-wiki-and-security/SKILL.md`.
