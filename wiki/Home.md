# SigmaOS-last

utmp session listing with durations and reboots

**Status:** Implemented · stability `beta` · rust · GPL-3.0-or-later

## Component Contract

- **Provides:** `last`, `sigmaos-last`
- **Depends on:** none declared
- **Test evidence:** `cargo test 11/11; differential-verified byte-identical vs reference last(1) across ~300 option/file combinations on synthetic + real wtmp corpora (stdout, stderr, exit codes)`
- **Next milestone:** None — full option surface implemented and verified

## Modules

- `ffi`

## Overview

utmp session listing with durations and reboots

- **Category:** system
- **Engine:** last
- **Tier:** 2
- **Language:** Rust
- **Provides:** `last`

`last` prints a list of users who have logged in and out on the local
system, read from `utmp`/`wtmp` records. The implementation is a
SigmaOS-native `last(1)` engine and is
differential-verified byte-identical against the reference tool.

## Usage

```
last [options] [username...] [tty...]
```

Options:

- `-f, --file <file>` — read records from `<file>` instead of the
  default wtmp (repeatable; `/var/log/wtmp`, or btmp in `lastb` mode)
- `-n, --lines <n>` / `-<digits>` — limit the number of entries shown
- `-s, --since <time>` / `-t, --until <time>` — time-window filters
  (`now`, `today`, `yesterday`, `@<epoch>`, `+<dur>`/`-<dur>`,
  `<N> ago`, weekday + strptime date/time forms)
- `-p, --present <time>` — who was logged in at a given time
- `-x, --system` — include shutdown/runlevel entries
- `-a, --hostlast` — move the host column to the end of the line
- `-R, --nohost` — suppress the host column
- `-w, --fullnames` — widen the user and domain columns
- `-F, --fulltimes` — ctime timestamps with seconds at both ends
- `-i, --ip` — numeric IP rendering instead of DNS names
- `-d, --dns` — reverse-DNS lookup of host addresses
- `--time-format <fmt>` — `notime`, `short`, `full`, `iso`
  (mutually exclusive with `-F`)
- `--hostlast`, `--nohost`, `--fulln`, `--sys` long forms as listed
- Operands filter sessions by username prefix, exact tty, or tty
  without the `tty` prefix; `--` ends option parsing

`lastb` mode is selected by argv[0] basename (`lastb` reads the
failure database instead of wtmp).

## Build & Test

```sh
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Integration tests build synthetic wtmp corpora and assert AAA-style
on session pairing, filtering, limits, pseudo-records, record
parsing, timestamp parsing, and basename handling. Differential
testing against the reference `last` covers stdout, stderr, and exit
codes across all option combinations.

## Contract

This component declares its interface in `COMPONENT.toml`:

- `provides` — capabilities other components may depend on
- `depends_on` — component names this component requires

## License

GPL-3.0-or-later — see [LICENSE](../LICENSE).

Part of the [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS)
multi-repository component ecosystem.

## What's next

- Declared next milestone: None — full option surface implemented and verified
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector & registry
- [SigmaOS-meta](https://github.com/AaryanSinghChauhan09/SigmaOS-meta) — fleet status & agent guide
- [SigmaOS-ISO](https://github.com/AaryanSinghChauhan09/SigmaOS-ISO) — bootable images + installers

## Links

- [Repository](https://github.com/AaryanSinghChauhan09/SigmaOS-last)
- [README](../README.md) · [AGENTS](../AGENTS.md) · [COMPONENT.toml](../COMPONENT.toml)
- [SigmaOS Fleet Registry](https://github.com/AaryanSinghChauhan09/SigmaOS)
- [SigmaOS Documentation](https://github.com/AaryanSinghChauhan09/SigmaOS/wiki)
