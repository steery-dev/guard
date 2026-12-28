# Steery Public Guard (`PolyForm-Shield-1.0.0`)

Verifiable source-available security guard and OS-kernel Locked Box supervisor for Steery.

> **Rollout status**: Shipped `Steery.dmg` and prebuilt `steery` CLI binaries already enforce end-to-end encryption and hardware signing and are rolling into Public Guard Locked-Box packaging incrementally. This repository is the live, verifiable source surface for independent audits, deterministic `--locked` builds, confinement/egress proofs, and self-built Guard installations.

## Quick Verification (4-Step Customer-Agent Audit)

```bash
./scripts/audit-agent-verify.sh --json
```

## Live Strict/BYOK Zero-Knowledge Egress Proof

```bash
cargo build --locked -p steery-guard-bin
./target/debug/steery-guard audit --egress --json
```

## Reproducible `--locked` Build & macOS Hash Verification

```bash
./scripts/build-guard-repro.sh --with-mac --verify-determinism
./scripts/verify-macos-macho.sh ./target/guard-repro-release/steery-guard --json
```

## Compile & Enroll Your Own Self-Built Guard

```bash
./scripts/build-and-install-self-guard.sh --ad-hoc
```

See `specs/PUBLIC_GUARD.md`, `specs/public-guard-ipc-v1.schema.json`, `profiles/macos/*.sb`, and `profiles/linux/seccomp-allowlist.json` for the complete architecture, kernel profiles, and closed IPC contract.
