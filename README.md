# Steery Guard

Verifiable source-available security boundary for Steery, licensed under **PolyForm Shield 1.0.0** (see [`LICENSE`](LICENSE)).

Customers and their AI agents can read, audit, verify reproducible SHA-256 build hashes, or compile and run their own self-built Guard from source.

## Repository Layout

- `crates/steery-guard-ipc/` — Canonical 46-op Guard IPC protocol, deny-by-default audience firewall, signed member messages, static integration templates, and URL policy.
- `crates/steery-guard-core/` — Self-contained Guard crypto, trust-chain verifier (`self_built_device` support), slow Guard update verifier (with opt-in manual approval), external kernel confinement checks, and zeroizing secret handle store.
- `crates/steery-guard-bin/` — Standalone `steery` Guard binary & locked-engine launcher (landing in PG-3).
- `apple/` — Thin Swift Guard shell (`SteeryGuard.app`), overlay-proof Touch ID sheets, keyless `SteeryWebHost.app`, and UniFFI bindings (landing in PG-3/PG-4).
- `profiles/` — macOS Seatbelt and Linux Landlock/seccomp confinement profiles.
- `scripts/` — Reproducible build, Cosign/Rekor verification, self-build install, and live 25-probe audit scripts.
- `specs/` — Canonical architecture spec (`PUBLIC_GUARD.md`) and 100%-closed IPC schema (`public-guard-ipc-v1.schema.json`).
