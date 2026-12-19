---
name: sigmaos-last-maintenance
description: "Maintain SigmaOS-last (system): utmp session listing with durations and reboots"
---

# SigmaOS-last Maintenance & Parity Skill

Use this skill whenever modifying `SigmaOS-last` code, manifests, tests, or documentation.

## 1. Current Component Status (Observed)

- **Component:** `SigmaOS-last` · **Version:** `0.1.0` · **Category:** `system` · **Maturity:** `Implemented`
- **Primary Language:** `Rust` · **Source Files:** 3 (2034 non-empty LOC) · **Dedicated Test Files:** 1
- **Rust Safety Guard (`#![forbid(unsafe_code)]`):** Missing — enforce in crate root
- **Provides:** `last`
- **Depends On:** None declared
- **Test Evidence:** cargo test 11/11; differential-verified byte-identical vs reference last(1) across ~300 option/file combinations on synthetic + real wtmp corpora (stdout, stderr, exit codes)
- **Next Milestone:** None — full option surface implemented and verified

## 2. Source of Truth

- `COMPONENT.toml`: component contract (`provides`, `depends_on`), version, and maturity.
- `STATUS.md` & `wiki/`: current working status, connections, and dated roadmap.
- `tools-sigmaos.sh`: fleet interconnect hook.
- Key source files: `src/ffi.rs`, `src/lib.rs`, `src/main.rs`

## 3. Domain Rules & Open-Source OS Parity (Kernel, Bootloader & Hardware Abstraction)

- **Competitor Parity Benchmarks (Internal Reference Only):** Arch/Linux LTS & hardened kernels, FreeBSD/OpenBSD kernel isolation, Redox/seL4 capability microkernel & Tock capsule patterns, systemd-boot/GRUB/Limine.
- **SigmaOS Core Mandates:**
  - **No Demo & No Stub:** ship real, tested code; never leave `todo!()` or dummy outputs.
  - **SigmaOS Identity Only:** never leak upstream/external project names into shipped code, comments, or UI. Maintain `GPL-3.0-or-later`.
  - **SOLID, GRASP & Systems Discipline:** Single Responsibility, Interface Segregation, Separation of Mechanism & Policy, Fail-Fast, Secure Defaults, DRY/KISS/YAGNI.
  - **Git & Security Hygiene:** single `main` branch (feature branches only for isolated tests, merged after passing), zero hardcoded secrets, no stale tags/releases.
- **Domain-Specific Rules:**
  - Enforce strict memory discipline, deterministic error handling, and explicit hardware/ABI boundaries.
  - Keep kernel/boot configuration declarative and swappable across Linux LTS/hardened and BSD-track targets.
  - Validate boot parameters, partition UUIDs, and firmware paths fail-fast before mutating boot state.
  - Never hardcode host-specific device paths or weaken Secure Boot / signature verification defaults.

## 4. Known Gaps & Competitor Parity Checklist

- [ ] Verify swappable kernel/bootloader contract in `COMPONENT.toml` and `tools-sigmaos.sh`.
- [ ] Add deterministic parser/config validation tests (including malformed boot entries and failure paths).
- [ ] Document hardware/QEMU boot verification evidence in `STATUS.md` and `wiki/`.
- [ ] Add `#![forbid(unsafe_code)]` to crate root (`src/lib.rs` / `src/main.rs`).

## 5. Mandatory Verification Gate

Run these checks before committing or marking any change done (never report a check as passing unless run on the final tree):

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo build
cargo test
```

When `[contract]` (`provides` or `depends_on`) changes, also run `make verify` in `SigmaOS`.
