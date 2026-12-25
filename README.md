# Steery Public Guard (`PolyForm-Shield-1.0.0`)

Verifiable source-available security guard and OS-kernel Locked Box supervisor for Steery.

## Quick Verification (4-Step Customer-Agent Audit)

```bash
./scripts/audit-agent-verify.sh --json
```

## Reproducible Build & macOS Hash Match

```bash
./scripts/build-guard-repro.sh --with-mac --verify-determinism
./scripts/verify-macos-macho.sh /Applications/Steery.app --json
```

## Compile & Enroll Your Own Self-Built Guard

```bash
./scripts/build-and-install-self-guard.sh --ad-hoc
```

See `specs/PUBLIC_GUARD.md` and `specs/public-guard-ipc-v1.schema.json` for the complete architecture and closed IPC contract.
