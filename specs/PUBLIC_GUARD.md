# Public Guard + Locked Box: Final-Form Architecture, IPC Protocol, and UX/DX Specification (v2)

Status: **v2 implementation-ready specification (approved scope)**.
Incorporates:
- Empirical macOS 27.0.1 Seatbelt baseline.
- Empirical macOS 26.7.3 security & architecture review findings (all 16 must-fix security controls enforced).
- Empirical UX, interfaces, and Mac app interactions findings (unified ONE-Guard host, unified web picture-tile surface, push-only paste).
- Locked product scope decisions: `strict_byok_claim`, `store_outside_v1`, and `customer_approved_guard_updates` (convenient everyday verified updates by default + opt-in manual Guard update approval with clickable git commit & attestation links + local checks).

Companion wire schema (generated from one canonical Rust enum `steery-guard-ipc`): [public-guard-ipc-v1.schema.json](public-guard-ipc-v1.schema.json).
Related specs: [ZERO_KNOWLEDGE.md](ZERO_KNOWLEDGE.md), [TRUST.md](TRUST.md), [SEALED_VALUES.md](SEALED_VALUES.md), [CREDENTIAL_BUNDLES.md](CREDENTIAL_BUNDLES.md), [GATEWAY.md](GATEWAY.md), [MCP_GATEWAY_FINAL.md](MCP_GATEWAY_FINAL.md), [MEETINGS_AND_DOCK.md](MEETINGS_AND_DOCK.md), [MAC.md](MAC.md).

---

## 0. Non-Negotiable Requirements & Locked Decisions

Customers verify Steery's zero-knowledge and hardware-signing promise without Steery revealing its proprietary product codebase (~95%+ remains closed).

| Dimension | Locked v2 Decision |
|---|---|
| **Trusted Computing Base (TCB)** | Customers trust (1) Apple (macOS kernel, Seatbelt, WindowServer, Secure Enclave, Notarization) or Linux kernel + TPM 2.0, (2) the CPU/chip, (3) bug-free **Public Guard** (~20k LOC clean Rust core + thin Swift macOS shell + signed, hash-pinned `steery-driver-*` binaries), and (4) their own live agent harnesses (`claude`, `codex`, `omp`, `pi`). |
| **Untrusted Components** | Customers do **not** need to trust Steery servers, Steery employees, Steery CI hosts, or closed **Locked Box** binaries (`steery-engine`, `SteeryUI`). Closed binaries are treated as **actively adversarial**. |
| **Zero-Trust Claim Scope (`strict_byok_claim`)** | The strict zero-trust claim (*"zero plaintext workspace data ever reaches Steery servers or server RAM"*) applies **strictly in Strict / BYOK (`own_key`) mode**. Default mode honestly discloses bounded stateless hosted judging and Guard-previewed operator reports. |
| **V1 Verified Platforms (`store_outside_v1`)** | **Developer ID Mac (`Steery.dmg` / self-built Guard)** and **Linux runtime (`steery`)** carry the full kernel Locked-Box proof. **Mac App Store (`SteeryMacStore`)** and **iPhone (`iOS`)** are explicitly **outside the v1 Locked-Box proof** (no `ExtensionKit` store split and no `SteerySignerIOS` in v1; both share the audited `steery-guard-core` Rust/UniFFI library and disclose OS sandbox limits honestly). |
| **License** | **PolyForm Shield 1.0.0** (`https://polyformproject.org/licenses/shield/1.0.0/`). Verifiable source-available — **never** called OSI "open source". Permits auditing, compiling, modifying internally, and running a self-built Public Guard; prohibits competing products. |
| **Guard Updates (`customer_approved_guard_updates`)** | Public Guard uses its own slow version track (`guard-vX.Y.Z`) independent of closed UI/engine releases. Default mode enforces external-root Cosign/Rekor + Apple notarization + monotonic anti-rollback + SHA-256 verification automatically. Opt-in **Manual Guard Update Approval Mode** halts Guard updates on a Guard confirmation sheet with clickable **git commit** and **build attestation (Cosign/SLSA/Rekor)** links plus local check verdicts before user approval. |
| **One Guard per Mac** | **Single `launchd`-managed Public Guard (`SteeryGuard.app`, `dev.steery.guard`)** owns the runtime, menu bar item, TCC permissions, Touch ID sheets, active meeting recordings, local doors, and keyless web helper (`SteeryWebHost.app`). Eliminates the duplicate Mac-app-to-runtime loopback door and keeps recordings alive if `SteeryUI` crashes. |
| **No Legacy Shims** | Ships cleanly via `STEERY_MIN_APP` and `STEERY_MIN_RUNTIME` force-updates (`AGENTS.md`). Updates `specs/WORKSPACES.md` (§"Trust inside a workspace") to retire the 2026-10-30 "machine re-checks nothing" clause. |

### High-Level Topology (ONE Guard per Mac + Keyless Web Helper)

```text
┌──────────────────────────────────────────────────────────────────────────────────────────┐
│ CUSTOMER MAC (Developer ID / Self-Built)                                                 │
│                                                                                          │
│  ┌────────────────────────────────────────────┐   0600 Unix Sock (FD 3)                  │
│  │ ONE PUBLIC GUARD (launchd, dev.steery.guard│◄─────────────────────────┐               │
│  │ SteeryGuard.app — Rust Core + Thin Swift)  │                          │               │
│  │ • All TLS/HTTPS/WSS + Deny-by-Default FW   │                          ▼               │
│  │ • Secure Enclave / Keychain / OpenMLS      │   ┌────────────────────────────────────┐ │
│  │ • Trust Chain + Holder + Wasm Evaluator    │   │ CLOSED LOCKED BOX: SteeryUI        │ │
│  │ • Non-Activating Touch ID WYSIWYS Sheets   │   │ (dev.steery.ui.locked, Seatbelt)   │ │
│  │ • Guard Secret Entry Panel (8 secret boxes)│   │ • ZERO network / ZERO disk writes  │ │
│  │ • Menu Bar + Mic/Meeting + BoxShortcut     │   │ • ZERO Keychain / ZERO TCC grants  │ │
│  │ • MacAccess + MacWindowShots + Gather      │   │ • ZERO Pasteboard / ZERO WebKit    │ │
│  │ • RegisterEventHotKey(Cmd+V) Push Paste    │   │ • Owns ONE Dock icon, Menu Bar,    │ │
│  │ • Per-Host URL Consent + Signed Updates    │   │   12 scenes, native vertical scroll│ │
│  └──────────────┬──────────────────┬──────────┘   └────────────────────────────────────┘ │
│                 │ FD 3             │ IPC (no keys!)                                      │
│                 ▼                  ▼                                                     │
│  ┌──────────────────────────┐  ┌───────────────────────────────────────────────────────┐ │
│  │ CLOSED: steery-engine    │  │ PUBLIC KEYLESS HELPER: SteeryWebHost.app              │ │
│  │ (strict-headless.sb /    │  │ • ZERO keys, ZERO Keychain, ZERO OpenMLS RAM          │ │
│  │  Linux netns+Landlock+   │  │ • isLockdownModeEnabled = true (0 UDP, 0 STUN DNS)    │ │
│  │  seccomp + execveat)     │  │ • 5-rule WKContentRuleList (fail-closed) + CSP none   │ │
│  │ • ZERO net/write/keys    │  │ • SOCKSv5 non-failover blackhole + guardBridge schema │ │
│  └──────────────────────────┘  └───────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────┬────────────────────────────────────────────────┘
                                          │ HTTPS/WSS (ciphertext)
                                          ▼
┌──────────────────────────────────────────────────────────────────────────────────────────┐
│ BLIND STEERY HUB (steery.dev — UNTRUSTED)                                                │
│ Stores ciphertext + routing metadata. 0 private keys, 0 OAuth tokens, 0 signing keys.    │
│ Strict/BYOK mode: 0 plaintext workspace data in server RAM.                              │
└──────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 1. Threat Model, Attacker Matrix & Verified Invariants

### 1.1 Threat Actors

| Actor | Capability | Mitigations in v2 |
|---|---|---|
| **`OPS`** | Persistent root compromise of `steery.dev` (API, Postgres, SeaweedFS, ClickHouse, TLS, host RAM) or rogue employee. | OpenMLS E2EE (`WRK_e`/`MRK_m`/`MACH_K`); signed `trust_chain`, `AccountRecord`, `SignedMemberMessage`, Touch ID `Go`; holder embedded Wasm evaluator; external-root Cosign/Rekor updates + anti-rollback; Strict/BYOK mode blocks hosted judge `plain`. |
| **`ADV-BOX`** | Actively backdoored closed `SteeryUI` or `steery-engine` attempting key/secret theft, covert egress, UI spoofing, Touch ID overlay clickjacking, TCC hijacking, clipboard scraping, or agent shell escape. | OS kernel Locked Box (`gui-windowserver.sb` / `strict-headless.sb` / Linux netns+Landlock+seccomp+`execveat`); distinct bundle ID (`dev.steery.ui.locked`) + `launchd`/`responsibility_spawnattrs_setdisclaim` TCC separation; zero keys/secrets cross IPC; Guard-owned Secret Entry Panel (all 8 password boxes); push-only `RegisterEventHotKey(Cmd+V)` paste; 3-stage Touch ID overlap watchdog + sanitized `localizedReason`; deny-by-default audience-classified op firewall; keyless `SteeryWebHost` with `isLockdownModeEnabled = true`; Guard-templated integrations & `folder_id` harness registry (no `git`, no free `cwd`). |
| **`LOCAL`** | Untrusted process running as same macOS/Linux user (`APP-1`, `APP-8`). | `0600` Unix domain sockets with kernel `LOCAL_PEERTOKEN`/`SO_PEERCRED` UID, multi-predicate confinement, and pinned executable/`SecCode` identity verification (per-boot 256-bit bearer on `127.0.0.1` only for HTTP-only MCP harnesses); zero user sign-in tokens handed to local listeners; Guard-encrypted local state (`os.kv_op`). |
| **`OUT`** | External network attacker, malicious `steery://` links (`APP-10`), malicious HTML/JS/WebRTC card visual (`APP-6`). | Keyless `SteeryWebHost` with `isLockdownModeEnabled = true` (0 UDP, 0 STUN DNS) + 5-rule fail-closed `WKContentRuleList` + CSP `connect-src 'none'` + non-failover SOCKSv5 blackhole; per-host full-URL consent; `com.apple.quarantine` on saved files; ANSI/OSC escape stripping. |

### 1.2 Hard Security Invariants (Every Claim Backed by Code & Kernel Enforcement)

1. **Zero Secret Material in Locked Box**: No Secure Enclave/TPM key, Keychain item, `WRK_e`/`MRK_m`/`MACH_K`/`FS_K`, OAuth/API token, credential bundle, recovery phrase, biometric `steery-box2` plaintext, or user-typed password/API key from any of the **8 secret input boxes** (`Controls.swift`, `ToolPoolView.swift`, `ConnectSlackDialog.swift`, `AccessCardView.swift`, `ModelPoolView.swift`) ever enters `SteeryUI` or `steery-engine` RAM. Server responses containing secret values are scrubbed inside Guard and replaced with opaque `secret_handle`s.
2. **External Kernel Confinement & Peer Identity Verification (No Self-Reported Health)**: `SteeryUI` and `steery-engine` never self-report `role`, `pid`, or `self_test`. The Public Guard launcher sends `sys.launcher_ready` **before** `execve`, and Guard verifies confinement and peer binary identity atomically via OS APIs (`LOCAL_PEERTOKEN` `audit_token_t` + multi-predicate `sandbox_check_by_audit_token` covering network, file-write, fork/exec, AppleEvents, Keychain/Pasteboard Mach lookups, and `$HOME` read + live `SecCode` / SHA-256 identity on macOS; `SO_PEERCRED` + `/proc/<pid>/status` `Seccomp: 2`/`NoNewPrivs: 1` + isolated `/proc/<pid>/ns/net` + `/proc/<pid>/exe` SHA-256 on Linux).
3. **Deny-by-Default Audience-Classified Outbound Firewall**: Every `net.catalog_call` op is checked against a closed per-role Rust allowlist annotated with audience class (`workspace_sealed`, `member_sealed`, `operator_plain_preview`, `outside_workspace_consent`, `read_only_metadata`). Unknown fields are **sealed by default** (fail-closed forward safety). Ops targeting outside the workspace (`pages.put` public/unlisted link, `shares.put`, external `chats.post`) require a **Guard Consent Sheet**. Ops sending plaintext to Steery operators (`bugs.put`, `ideas.put`) show a **Guard Preview Sheet**. Hosted judge `plain` bytes are governed solely by Guard config (never an IPC flag) with a hard bytes/hour cap in default mode and **0 bytes** in Strict/BYOK mode.
4. **Overlay-Proof WYSIWYS Touch ID**: Guard presents a non-activating panel beside macOS's native Touch ID dialog, starts Touch ID **immediately** (zero extra click), repeats the canonical action in `LAContext.localizedReason` (escaped against RTL bidi overrides `U+202A–U+202E`/`U+2066–U+2069` and control chars), and runs a **3-moment overlap check** (`CGWindowListCopyWindowInfo(.optionOnScreenAboveWindow, sheetWindowNumber)` before start, before sign, and during biometric wait) cancelling `LAContext` immediately if any window overlaps Guard's sheet.
5. **Keyless, Zero-WebRTC/Zero-DNS Web Airlock**: `SteeryWebHost.app` runs in a separate **keyless** public helper process with `defaultWebpagePreferences.isLockdownModeEnabled = true` (empirically verified: 0 UDP, 0 STUN DNS), 5 separate `WKContentRuleList` rules (fail-closed on compile error), CSP `connect-src 'none'`, `WKWebsiteDataStore.nonPersistent()`, and non-failover SOCKSv5 blackhole proxy.
6. **Signed Member Messages & Single-Use Destination-Bound Handles**: Outgoing member throws/messages are signed by the sending device's `trust_chain` key as `SignedMemberMessage { v, author, workspace_id, destination, body_sha256, nonce, expires_at, chain_head, signature }` ("sent from a member's trusted device"). Guard mints single-use, TTL-bounded `words_handle`s cryptographically bound to `(session_id, harness, folder_id)`.
7. **Zero Arbitrary Exec / Zero Free-Text Config Writes / Zero Symlink Races**: Closed `steery-engine` cannot pass free `cwd` paths (uses Guard-issued `folder_id`s), cannot invoke `git` (removed from harness registry to close `.git/hooks` escape), and cannot pass free text to `rt.fs_apply_integration` (sends `{ driver, entry_id }` only; Guard renders public auditable templates). All scoped reads use `O_NOFOLLOW_ANY` (macOS) or `openat2(..., RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` (Linux).

### 1.3 Honest Residual Limits (Zero Snake Oil)

1. **Closed Code Influence Over Live Agents**: Closed `SteeryUI` and `steery-engine` still orchestrate tool results (`rt.local_mcp`), `engine_note` context, and non-strict compose flows. Because user coding harnesses (`claude`, `codex`, `omp`, `pi`) intentionally hold shell access (`intent/principles/privacy-security.md#trust-the-agent-process-and-shell-do-not-sandbox-that-layer`), a malicious closed binary could still attempt indirect prompt injection against an agent. Mitigations: Guard logs **all** engine text reaching agents, Guard shows outgoing member messages (Guard-owned compose in Strict mode), and hardware Touch ID / Face ID enforcement on protected credentials and production rules (`TRUST.md` §2) remains the cryptographic stop-gate.
2. **Mac Full Control (`sudo NOPASSWD`)**: Enabling **Full Control** (`/etc/sudoers.d/steery-<user>`) grants passwordless root to processes/agents running as the user, which **disables local confinement guarantees**. Guard displays this explicitly in the Full Control toggle sheet and `steery guard status`.
3. **Default Mode vs Strict/BYOK Mode**: Default mode sends bounded checked prose (`plain`) to Steery's stateless judge RAM. Zero-trust against Steery server RAM holds **only in Strict / BYOK (`own_key`) mode**.
4. **Mac App Store (`SteeryMacStore`) & iPhone (`iOS`)**: Outside v1 Locked-Box proof (`store_outside_v1`). Both link the audited Rust/UniFFI `steery-guard-core` library and encrypt egress, but lack OS-enforced closed-UI confinement.
5. **Signed Drivers in TCB**: `steery-driver-*` binaries execute outside the box; they are signed, hash-pinned, and explicitly counted inside the audited trusted code surface alongside Public Guard.
6. **Ubuntu 24.04 Unprivileged User Namespace Restriction**: Hosts setting `kernel.apparmor_restrict_unprivileged_userns=1` prevent Layer 1 `CLONE_NEWNET` without an AppArmor profile; Layers 2 & 3 (Landlock + `seccomp-bpf` + `execveat`) still block network, disk writes, and exec in kernel space, and `steery guard status` reports the exact active layers honestly.
7. **Lampson Confinement Limit**: Sub-bit timing/size modulation across legitimate API calls and short Tier 0 metadata labels remains a theoretical covert channel; bulk exfiltration of keys, tokens, files, clipboard, and transcripts is structurally eliminated.

---

## 2. Clean Public Guard Core (~20k LOC Rust + Thin Swift), PolyForm Shield & Reproducible Builds

### 2.1 Prerequisite P0: Rotate Committed Apple Signing Keys & Fresh Git History

Before publishing `github.com/steery-dev/guard`:
1. Revoke and rotate **all** release signing certificates and App Store Connect API keys previously stored in internal build repositories.
2. Move all signing certificates and API keys to hardware-backed or ephemeral release-host secrets outside git.
3. Initialize `github.com/steery-dev/guard` as a **brand-new repository with fresh git history** (zero signing secrets, zero internal history).

### 2.2 Clean New Rust Core via UniFFI (Eliminating `steery-types` Cycles & Duplicate Swift Crypto)

Auditing `crates/steery-types/src/` revealed **8 mutual dependency cycles** across `trust.rs`, `trust_ops.rs`, `trust_envelope.rs`, `trust_outpost.rs`, `trust_quorum.rs`, `signature.rs` (which imports `Card`, `Block`, `Control`, `PutCard`, `Answer`), plus missing guard files (`chain.rs` 2,512 LOC, `auth.rs` 1,553 LOC, `cli_broker/` 2,276 LOC). Extracting those files piecemeal would drag half of `steery-types` into the public repo and duplicate ~7.4k LOC of Swift trust logic.

**Final-Form v2 Architecture**: Write a **clean, self-contained ~20k LOC Rust Guard Core** with **zero dependency on `steery-types`**, exposed to Swift via **UniFFI** as **one single cryptographic & trust implementation** across macOS, Linux, and iOS:

```text
guard/ (github.com/steery-dev/guard, PolyForm Shield 1.0.0 — ~30k LOC total)
├── LICENSE.md                        # PolyForm Shield 1.0.0 + Competing Product notice
├── SECURITY.md                       # Threat model, Rekor roots, 4-step agent audit
├── rust-toolchain.toml               # Exact pinned Rust toolchain
├── xcode-toolchain.toml              # Exact pinned Xcode + Swift toolchain
├── Cargo.toml / Cargo.lock           # Locked workspace, zero git-head deps
├── schemas/
│   └── public-guard-ipc-v1.schema.json   # GENERATED from steery-guard-ipc Rust enum!
├── profiles/
│   ├── macos/gui-windowserver.sb     # Verified Seatbelt profile for SteeryUI
│   ├── macos/strict-headless.sb      # Verified Seatbelt profile for steery-engine
│   └── linux/seccomp-allowlist.json  # Declarative syscall allowlist -> BPF
├── rust/
│   ├── steery-guard-ipc/             # (~2.5k LOC) ONE canonical Rust enum for all 46 ops,
│   │                                 # SignedMemberMessage, audience allowlist, 64 KiB codec,
│   │                                 # JSON Schema + Swift type codegen!
│   ├── steery-guard-core/            # (~12k LOC) Clean zero-cycle OpenMLS (steery-mls),
│   │                                 # TrustEnvelope v2, STZKB1, STSB2F, trust_chain,
│   │                                 # AccountRecord, Holder + embedded trust-evaluate Wasm,
│   │                                 # SignedMemberMessage, chain.rs/auth.rs/cli_broker core,
│   │                                 # UniFFI Swift bindings (ONE crypto/trust impl!)
│   ├── steery-guard-custody/         # (~2.5k LOC) Secure Enclave, Linux TPM 2.0, LAContext
│   ├── steery-guard-net/             # (~2.5k LOC) TLS client, deny-by-default audience FW,
│   │                                 # plain-bytes/hr cap, secret handle scrubber, 0600 UDS
│   ├── steery-guard-update/          # (~1.5k LOC) Slow guard-vX.Y.Z track, Cosign/Rekor +
│   │                                 # Apple notarization + anti-rollback + manual approval
│   ├── steery-guard-sandbox/         # (~2.0k LOC) macOS Seatbelt + Linux execveat/Landlock/
│   │                                 # seccomp + external kernel check + 25-probe live audit
│   ├── steery-guard-bin/             # (~1.5k LOC) Unified `steery` / `SteeryGuard` daemon
│   └── trust-evaluate-wasm/          # (~0.8k LOC) Deterministic no-host Circlet Wasm source
├── apple/
│   ├── Package.swift                 # Thin Swift package wrapping steery-guard-core UniFFI
│   ├── Sources/SteeryGuardBridge/    # (~1.2k LOC) GENERATED IPC Swift types + UniFFI glue
│   ├── Sources/SteeryGuardUI/        # (~2.5k LOC) Non-activating Touch ID WYSIWYS sheet +
│   │                                 # 3-stage overlap watchdog, Guard Secret Entry Panel,
│   │                                 # Biometric Reveal sheet, Recovery sheet, URL Consent,
│   │                                 # Crash Recovery window, Guard Update Approval sheet
│   ├── Sources/SteeryGuardHost/      # (~2.5k LOC) ONE launchd SteeryGuard.app shell: menu bar,
│   │                                 # RegisterEventHotKey(Cmd+V), BoxShortcut, MacAccess,
│   │                                 # MacWindowShots, Gather, Dictation/MeetingAudio,
│   │                                 # MacCalendar, MacDock, TerminalOpen (Touch ID), ShareMac
│   ├── Apps/SteeryLauncher/          # (~200 LOC) Thin PID-1000 launcher -> connect launchd
│   │                                 # Guard (FD 3) -> FDs 0-2 /dev/null -> Seatbelt -> execve
│   └── Apps/SteeryWebHost/           # (~1.2k LOC) KEYLESS public helper app: Lockdown Mode
│                                     # WKWebView, 5-rule fail-closed ContentRuleList, CSP,
│                                     # SOCKSv5 blackhole, guardBridge schema, picture tiles
└── scripts/
    ├── codegen-ipc.sh                # Generates JSON Schema + Swift IPC types from Rust enum
    ├── build-reproducible-rust.sh    # RUSTC_WRAPPER="", CARGO_INCREMENTAL=0, locked
    ├── build-reproducible-mac.sh     # Pinned Xcode, -Xlinker -reproducible
    ├── verify-macos-macho.sh         # Strip LC_CODE_SIGNATURE, verify Team ID + SHA + Rekor
    ├── build-and-install-self-guard.sh # Customer self-build with stable local signing identity
    └── audit-agent-verify.sh         # 4-step customer-agent audit runner
```

**Size Reduction**: ~**32k LOC total** (~25k Rust + ~7.6k Swift, down from ~60k LOC in v1!) — **~2.0% of the total Steery monorepo** and **~5% of active client code**, with **one** cryptographic engine shared via UniFFI!

### 2.3 Reproducible Builds, Self-Built Guard & Slow Guard Update Track

1. **Deterministic Builds (`SUP-3`, `SUP-4`, `SUP-5`, `SUP-10`)**:
   - Public Guard releases export `RUSTC_WRAPPER=""` (no Kache), `CARGO_INCREMENTAL=0`, `--locked`, `SOURCE_DATE_EPOCH`, `--remap-path-prefix`, `-C codegen-units=1`, pinned `zig`/`cargo-zigbuild` for byte-identical Linux ELFs, and pinned Xcode (`ZERO_AR_DATE=1`, `-Xlinker -reproducible`) for macOS Mach-O payload verification after `codesign --remove-signature` on a temp copy.
   - Every release publishes Cosign + SLSA v1.0 provenance to the public Rekor transparency log.
2. **Self-Built Guard Signing & Presence Key Class (Fixing Ad-Hoc Exit 137)**:
   - macOS kills (`SIGKILL`, exit 137) ad-hoc signed binaries claiming `keychain-access-groups`, and `steery-server` rejects unattested presence keys.
   - **Fix**: `scripts/build-and-install-self-guard.sh` signs self-built `SteeryGuard.app` using either (a) the customer's own **stable local signing identity** (personal Apple Development or Corporate Developer ID certificate, preserving Secure Enclave + `keychain-access-groups`), OR (b) an ad-hoc build profile that **omits `keychain-access-groups`** (storing keys in the app's own default Keychain access group without crashing!).
   - On `trust_chain`, `device_added` supports a workspace-policy-allowed **`self_built_device`** class enrolled via **1 hardware-signed Go from an existing trusted device** (no Steery Team ID App Attest required).
3. **Decoupled Slow Guard Update Track (`customer_approved_guard_updates`)**:
   - Guard version (`guard-vX.Y.Z`) changes rarely and never auto-updates silently from an unverified server pointer.
   - Closed `SteeryUI` and `steery-engine` continue updating fast under Guard supervision (Guard verifies Steery release signature + SHA-256 + `MIN_APP`/`MIN_RUNTIME`).
   - **Default Mode**: Guard downloads a new `guard-vX.Y.Z` only after locally verifying (1) external-root Cosign/Rekor attestation (pinned public root keys baked into Guard, NOT fetched from `steery.dev`!), (2) Apple Developer ID notarization, (3) strict monotonic anti-rollback counter (`new_seq > installed_seq`), and (4) SHA-256 match.
   - **Opt-In Manual Guard Update Approval Mode**: Guard holds the update and displays a Guard Update Approval sheet containing clickable links to the **exact git commit** (`github.com/steery-dev/guard/commit/<sha>`) and **build attestations** (Cosign/SLSA/Rekor URL), displays green/red results of local checks (external root signature, anti-rollback, optional local probe/hash check), and installs only when the user taps **Approve** (with Touch ID in Strict mode).

---

## 3. Rust Runtime & CLI Architecture (`steery-guard` + Locked `steery-engine`)

### 3.1 ONE Guard per Mac & Unified `steery` Entrypoint

- **On macOS**: The `launchd`-managed **`SteeryGuard.app`** (`dev.steery.guard`) IS the one resident Guard for both the Mac app (`SteeryUI`) and the CLI/runtime (`steery-engine`)!
  - `SteeryGuard.app` exposes `~/.config/steery/run/guard.sock` (`0600` Unix socket, verified via `LOCAL_PEERPID` / UID).
  - Running `steery <cmd>` invokes the lightweight Public Guard CLI shim, which talks to the resident `SteeryGuard.app` over `guard.sock` (`< 1 ms` latency, zero cold sandbox init; spawns ephemeral locked `steery-engine` only when the daemon is stopped).
  - `SteeryGuard.app` holds the runtime menu bar item, active meeting recordings, Secure Enclave custody, OpenMLS rings, Holder, and Touch ID sheets — completely eliminating the redundant Mac-app-to-runtime loopback door!
- **On Linux**: `steery` (Public Guard binary managed by `systemd --user`) spawns locked `steery-engine` over an inherited `socketpair(AF_UNIX, SOCK_STREAM)` (FD 3) and owns `~/.config/steery/run/guard.sock` + TPM 2.0 (`/dev/tpmrm0`).

### 3.2 Closing Every Agent-Shell Escape Vector

Closed `steery-engine` (running inside `strict-headless.sb` on macOS or Linux netns+Landlock+seccomp) CANNOT reach the user's shell directly or indirectly through unconstrained broker RPCs:

1. **Signed Member Messages (`SignedMemberMessage`) & Single-Use Destination-Bound `words_handle`**:
   - Every outgoing member throw or chat steer is signed on the member's trusted device (`trust.request_member_message` or CLI `steery throw`):
     ```json
     {
       "v": 1,
       "author": "<member_uuid>",
       "workspace_id": "<workspace_uuid>",
       "destination": { "kind": "session|new|workspace", "id": "<uuid_or_empty>" },
       "body_sha256": "<64-hex>",
       "nonce": "<32-hex>",
       "expires_at": "2026-12-25T11:30:00Z",
       "chain_head": "<64-hex>",
       "signature": "<base64url-ecdsa-p256>"
     }
     ```
   - Guard verifies `SignedMemberMessage` against its pinned `trust_chain` (replacing the obsolete 2026-10-30 clause in `specs/WORKSPACES.md`!).
   - Guard mints a **single-use, 5-minute TTL `words_handle`** bound strictly to `(session_id, harness, folder_id)`. Reusing a `words_handle` or redirecting it to another session/folder fails with `POLICY_DENIED`.
   - UI and docs describe this honestly as **"sent from a member's trusted device"** (not "typed by a member").
2. **Templated Harness Integrations (`rt.fs_apply_integration`)**:
   - Closed `steery-engine` NEVER supplies file content (`content_utf8` removed!).
   - Engine sends ONLY `{ driver: "claude-code"|"codex"|"omp"|"pi"|"antigravity", entry_id: "mcp_config"|"hook_loader"|"plugin_pointer" }`.
   - **Public Guard itself** renders the static, audited template (pointing strictly to Guard's own MCP door/hook binary) and merges it safely using `O_NOFOLLOW_ANY` / `openat2(RESOLVE_BENEATH)`.
3. **Guard Folder Registry & No `git` in Harness Allowlist (`rt.spawn_harness`)**:
   - **`git` is REMOVED** from the harness registry (prevents closed engine from invoking `git` in an attacker-controlled directory with `.git/hooks` / `core.fsmonitor`!).
   - Guard maintains a **user-approved workspace folder registry** (populated via Guard `NSOpenPanel` or `steery folder add <path>`) and hands out opaque **`folder_id` UUIDs** (`rt.spawn_harness` takes `folder_id`, NEVER a free `cwd` string!).
   - On macOS, harness binaries (`claude`, `codex`, `omp`, `pi`, `antigravity`) are pinned by **canonical path + Apple Developer Team ID** (not brittle per-update binary hashes for third-party CLIs!). Steery's own **`steery-driver-*`** binaries are **signed, hash-pinned, and counted as trusted code**.
4. **Outgoing Member Message Visibility & Engine-Text Audit Log**:
   - Guard displays outgoing member throws in a confirmation toast/bar (and uses a **Guard-owned compose box** in Strict mode!).
   - Guard writes every `engine_note` and every `rt.local_mcp` response delivered to an agent into an append-only local audit log (`~/.config/steery/guard-agent-io.jsonl`) with ANSI/OSC terminal escapes stripped.

---

## 4. Full Mac App Split (`SteeryMac` Dev ID) & UX/DX Specification

> **V1 Scope (`store_outside_v1`)**: Full kernel Locked-Box confinement ships on **Developer ID Mac (`Steery.dmg` & self-built Guard)**. `SteeryMacStore` (Mac App Store) stays outside the v1 proof (no `ExtensionKit` split in v1) and shares the audited Rust/UniFFI `steery-guard-core` library.

### 4.1 Launch Topology, Distinct Bundle ID, TCC Isolation & Crash Recovery

```text
1. launchd keeps ONE SteeryGuard.app (dev.steery.guard, LSUIElement=true) running.
   • Holds ALL TCC grants: Mic, Audio Capture, Calendar, Accessibility (⇧⇧⇧), Screen Recording
     (MacWindowShots & Conjure Snap), AppleEvents, Keychain/Enclave, group.dev.steery.
   • Runs Rust runtime + menu bar item + active meeting recordings + Touch ID sheets.
   • Spawns keyless SteeryWebHost.app on demand (responsibility_spawnattrs_setdisclaim).

2. User clicks Steery.app (ONE Dock icon, PID 1000):
   • Steery.app/Contents/MacOS/Steery [Public Guard Launcher, ~200 LOC, ZERO entitlements]
   • Connects to SteeryGuard.app's 0600 Unix socket (~/.config/steery/run/guard.sock)
     (bootstraps launchd agent via SMAppService / launchctl kickstart if not running;
      any direct spawn uses responsibility_spawnattrs_setdisclaim so TCC NEVER lands on UI!).
   • Keeps connected socket as FD 3; redirects FDs 0, 1, 2 to /dev/null; closes all FDs > 3.
   • Passes TZ, LANG, -AppleLocale, and -AppleLanguages (read from system defaults before lock)
     so clocks, dates, and localization never reset to GMT / US AM-PM.
   • Sends `sys.launcher_ready` BEFORE execve.
   • Applies `sandbox_init_with_parameters(gui-windowserver.sb)` and runs local self-test.
   • Calls execve("Steery.app/Contents/Helpers/SteeryUI.app/Contents/MacOS/SteeryUI")
     signed with DISTINCT bundle ID `dev.steery.ui.locked` (NEVER `dev.steery.app`!).
   • Guard verifies PID 1000 confinement and binary/SecCode identity EXTERNALLY via `LOCAL_PEERTOKEN` + `sandbox_check_by_audit_token()` + `SecCodeCopyGuestWithAttributes()`,
     then pushes `sys.guard_ready { tz, locale, languages, theme, saved_settings }` (Frame 0 zero flicker!).

3. Crash Recovery:
   • If SteeryUI crashes or is killed by Seatbelt, `SteeryGuard.app` stays alive!
   • Active meeting audio recordings continue uninterrupted!
   • Guard shows a native Guard Recovery Window with crash reason, [Check for updates], and [Open again].
```

**Exact Bundle & Entitlement Matrix (`SteeryMac` Dev ID)**:

| Bundle | Ownership | Bundle ID | Entitlements |
|---|---|---|---|
| `Steery.app/Contents/MacOS/Steery` (Launcher) | **Public Guard** | `dev.steery.app` | Hardened Runtime ONLY (zero Keychain, App Group, or TCC entitlements) |
| `Steery.app/Contents/Helpers/SteeryUI.app` | **Closed** | **`dev.steery.ui.locked`** | Hardened Runtime ONLY (distinct bundle ID ensures zero TCC attribution!) |
| `Steery.app/Contents/Helpers/SteeryGuard.app` | **Public Guard** | `dev.steery.guard` | Hardened Runtime + `group.dev.steery` + `keychain-access-groups` + `audio-input` + `apple-events` + Calendar/ScreenRecording/Accessibility TCC |
| `Steery.app/Contents/Helpers/SteeryWebHost.app` | **Public Guard (Keyless)** | `dev.steery.webhost` | Hardened Runtime + `app-sandbox = true` + `network.client` (strictly for WebKit XPC bootstrap, trapped by Lockdown Mode + SOCKSv5 blackhole; **ZERO** Keychain, **ZERO** App Group, **ZERO** OpenMLS RAM!) |
| `Steery.app/Contents/PlugIns/SteeryShareMac.appex` | **Public Guard** (~400 LOC) | `dev.steery.app.share` | `app-sandbox = true` + `group.dev.steery` + `network.client` (shared ONLY with `SteeryGuard.app`) |

### 4.2 Unified Web Airlock (`SteeryWebHost.app`) — Zero WebRTC/DNS Leaks & One Scroller

Empirical WebKit testing proved WebRTC + STUN sent **8–10 UDP packets + DNS lookup** past naive content filters, and WebKit rejected regex alternation `(https?|wss?|ftp)` in `WKContentRuleList`. In addition, the Mac design system preserves unified web charts (`intent/ui/design-system.md#all-charts-use-the-unified-webview-component-library`), opens Meadow in the user's browser, keeps **one vertical scroller** owned by `SteeryUI`, and collapses inline web rendering into **one unified web surface**.

#### Five-Layer Keyless `SteeryWebHost.app` Airlock (Empirically Verified 0 UDP / 0 DNS)

1. **Keyless Process Isolation**: `SteeryWebHost.app` holds **zero keys, zero Keychain access, zero App Group, and zero `WRK_e`/`MRK_m`**. `SteeryGuard` decrypts HTML/ZIP/blobs first and passes only decrypted view payloads over a private helper socket.
2. **WebKit Lockdown Mode (`defaultWebpagePreferences.isLockdownModeEnabled = true`)**: Public Apple WebKit API — disables WebRTC, STUN, JIT, and unsafe web APIs (**empirically verified on macOS 26.7.3: 0 UDP packets, 0 DNS lookups**!).
3. **5-Rule Fail-Closed `WKContentRuleList`**: Five separate URL-filter rules (`^http://.*`, `^https://.*`, `^ws://.*`, `^wss://.*`, `^ftp://.*`, no regex alternation). If compilation fails for any reason, `SteeryWebHost` **fails closed** and refuses to create any `WKWebView`.
4. **Strict CSP + Non-Persistent Data Store**: Every response from `steery-guard-web://` carries `Content-Security-Policy: default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'none'; frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none';` on `WKWebsiteDataStore.nonPersistent()`.
5. **Non-Failover SOCKSv5 Blackhole + Closed `guardBridge` JS Schema**: `dataStore.proxyConfigurations = [ProxyConfiguration(socksv5Proxy: guardBlackholeLoopback)]` (`allowFailover = false`), trapping any hypothetical bypass and killing the WebContent process. All JS→Guard messages validate strictly against a closed `guardBridge` union schema (`measure_height | hover_hit | select_explain | zipper_depth | form_value | session_ask | open_link`).

#### Unified Web Surface Disposition (All 15 `WKWebView` Files — Zero Meadow WebView, Zero Swift Charts Rewrite)

| Surface Group | Files Covered | Final-Form v2 Architecture |
|---|---|---|
| **One Unified Inline Picture Surface (`web.surface_render` + `web.surface_hover`)** | `MermaidDiagram.swift`, `ChartWebView.swift`, `VisualBlock.swift`, inline `PageBlock.swift`, inline `InstanceDisplays.swift`, `WebViewPool.swift`, `InlineExplain.swift`, `CardIntroduction.swift`, `SessionAsks.swift`, `Zipper.swift` | **ONE scroller (`SteeryUI` owns 100% of vertical scroll; zero wheel forwarding!)**:<br>• `SteeryWebHost` renders Mermaid, unified web charts (preserving `intent/ui/design-system.md`), card visuals, and inline pages into Retina picture tiles handed to `SteeryUI` via `SCM_RIGHTS` read-only FD.<br>• Charts & Zipper visuals support **`onHover` by position** (`web.surface_hover { surface_id, x, y }` → native tooltip/hit metadata) without live pixel streaming!<br>• Clicking an interactive visual, page, or display opens the live interactive window in `SteeryWebHost` (`web.window_open`).<br>• **Empirical `EXHostViewController` Gate Settled on macOS 27.0.1 (Apple Silicon)**: Unconfined control discovers and spawns `GuardWeb.appex`, while Seatbelt `gui-windowserver.sb` fails at discovery (`kLSApplicationNotFoundErr`, `EPERM` on `sandbox_extension_issue_file_to_process`) and even weakened profiles opening `lsd.mapdb`/`lsd.modifydb`/`runningboard`/`pluginkit.pkd`/`extensionkitservice`/`file-issue-extension` are still rejected by `extensionkitservice` with `com.apple.extensionKit.errorDomain Code=16 ("Host is not entitled observe")`. Picture-tile + `onHover` + click-to-window is therefore locked in with zero `gui-windowserver.sb` regressions.<br>• **Empirical Locked-Box v2 Gate Settled on macOS 27.0.1 (Apple Silicon)**: External `sandbox_check(pid, "network-outbound", 0)` returns `1`; AppKit launches under `gui-windowserver.sb` with whole-bundle read, 7 Mach lookups, `file-read-xattr` for Metal shaders, and preserved `TZ`; TCP/UDP, disk writes, `$HOME/.ssh`, Keychain, Pasteboard, `/bin/sh`, LaunchServices, AppleEvents (Finder/Terminal), `AXIsProcessTrusted`, and `CGPreflightScreenCaptureAccess` are all denied; 3-stage `CGWindowListCopyWindowInfo` watchdog catches level-1000 click-through overlays over `.modalPanel`; keyless `SteeryWebHost` Lockdown Mode + 5-rule `WKContentRuleList` + CSP + SOCKSv5 blackhole yields 0 leaks and 0 blackhole hits. |
| **Standalone Guard-Owned Web Windows (`web.window_open`)** | `CanvasPanel.swift` (`CanvasWindow`), `PageWindow`, `AppStandaloneWindow`, `MacConjurePanel.swift` (`MacDock`), `MacUILibraryView.swift` | Owned directly by `SteeryWebHost.app` (managed by `SteeryGuard`), native 120Hz WebKit directly on WindowServer behind all 5 airlock layers. |
| **Meadow (`MacMeadow.swift`)** | `MacMeadow.swift` | **Opens in the user's default web browser** (eliminates the sole remote-network `WKWebView` completely!). |

### 4.3 Overlay-Proof WYSIWYS Touch ID & Guard Secret Entry Panel

1. **Touch ID Confirmation Sheet (`trust.request_go_sign`, `trust.request_entry_cosign`, `trust.request_card_answer`, `trust.request_onboard_sign`)**:
   - Preserves `intent/principles/privacy-security.md#clear-customizable-approval-dialog-for-every-touch-id-prompt`: displays **card title, requester, plain-language reason, exact command/arguments, scope, and 8-word chain head** in a **non-activating Guard panel** beside Apple's system Touch ID dialog.
   - **Zero extra click**: `LAContext.evaluateAccessControl` starts **immediately** when the panel appears!
   - **Sanitized `localizedReason`**: Repeats the canonical action summary inside Apple's system Touch ID `localizedReason` after stripping ASCII control characters (`< 0x20`, `0x7F`) and Unicode bidi overrides (`U+202A–U+202E`, `U+2066–U+2069`, `U+200E`, `U+200F`).
   - **3-Moment Overlap Watchdog (Fixes Level-1000 Click-Through Overlay)**: Guard queries `CGWindowListCopyWindowInfo(.optionOnScreenAboveWindow, sheetWindowNumber)` at (1) pre-show, (2) pre-Touch ID start, and (3) every 50 ms during biometric wait. If **any** window rect (from `SteeryUI` or any unknown process) intersects Guard's panel frame, Guard immediately calls `laContext.invalidate()`, closes the sheet, logs a tamper alert, and returns `POLICY_DENIED`.
   - **`os.open_terminal`**: Requires **Touch ID** (not a mere click!) on Guard's canonical sheet displaying the exact shell command before AppleScript executes.
   - **24-Word Recovery Phrase (`trust.chain_and_recovery`)**: Requires **Touch ID** before revealing or copying inside Guard's own sheet.
2. **Guard-Owned Secret Entry Panel (`trust.request_secret_input`) — Closing All 8 Closed Password Boxes**:
   - Replaces all 8 `SecureField` inputs in closed `SteeryKit` (`Controls.swift`, `ToolPoolView.swift`, `ConnectSlackDialog.swift`, `AccessCardView.swift`, `ModelPoolView.swift`) with a clean Guard-triggered input sheet.
   - Closed `SteeryUI` shows a `"Enter secret…"` button (or `"Given"` once entered) and invokes `trust.request_secret_input { kind, label, allowed_hosts? }`.
   - Guard opens its own non-spoofable secure input sheet (with overlap watchdog), captures the secret directly into Guard RAM, seals it immediately (`WRK_e`/`MRK_m`/holder seal), and returns only `{ secret_handle: UUID, label_hint: "Given" }` to `SteeryUI`.
3. **Biometric Sealed-Value Reveal (`trust.request_sealed_reveal`)**:
   - Guard runs Touch ID, opens `steery-box2`/`STSB2F` in Guard RAM, displays Guard's scrollable Secure Reveal Sheet, and writes copies using **`.currentHostOnly`** + `org.nspasteboard.ConcealedType` + `org.nspasteboard.TransientType` with 60s auto-wipe.

### 4.4 Effortless Daily Mac UX: Push-Only Paste, Per-Host URLs, 10 Missing Features & Dev Ergonomics

| Surface | Final-Form v2 Design |
|---|---|
| **Clipboard Paste (DELETE `os.clipboard_read`!)** | `os.clipboard_read` is **deleted**. While `SteeryUI` is frontmost, `SteeryGuard` registers **`Cmd+V`** via Carbon **`RegisterEventHotKey`** (zero TCC permissions!). On genuine hotkey press, Guard reads `NSPasteboard.general` once, **refuses any item containing `org.nspasteboard.ConcealedType` or `org.nspasteboard.AutoGeneratedType`** (password managers), converts copied files to opaque `attachment_id`s, and pushes **`os.paste_push`** to `SteeryUI`. `DeeplinkPasteboard` runs strictly inside Guard (only `steery://` URLs forwarded). |
| **Clipboard Copy (`os.clipboard_write`)** | Closed `SteeryUI` ships an **in-process `NSPasteboard` stand-in** intercepting AppKit's native `NSTextView` copy responder across all 109 selectable-text sites + 87 text fields, forwarding cleanly through Guard's rate-limited `os.clipboard_write` (4 MiB max, frontmost check). |
| **External Links (`os.open_url`)** | **Replaces `KnownLinkSet` with Per-Host Full-URL Consent**: Allowed schemes = `https`, `http`, `mailto`, `steery`, `slack`, `x-apple.systempreferences`. First click on a host displays Guard's compact consent sheet showing the **verbatim full URL** + optional `"Always allow <host>"`. Shortened paths of known GitHub/Linear links (same host, path prefix, **no query string**) open without re-prompting. Guard **never** trusts URLs constructed/written by the closed box itself without explicit user consent. |
| **File Pickers & Drag-and-Drop (`os.pick_open_files`, `os.pick_save_file`)** | `SteeryUI` sends `sys.focus_yield` (dims active window + passes window rect), then Guard displays `NSOpenPanel`/`NSSavePanel` over it. Supports **`allow_directories: true`** for folder attachments (`Gather`, returning `folder_id` + summary). Drag-and-drop (`MacThrowView`/`Briefings`) ingests dropped files into Guard `attachment_id`s via `mach-register` drag-drop + Guard handoff. Every file saved via `os.pick_save_file` gets macOS **`com.apple.quarantine`** xattr set by Guard! |
| **Mic, Dictation & Meeting Audio (`os.audio_control`, `os.audio_event`)** | Lives in the ONE `launchd` `SteeryGuard.app`. **Zero new Recording Pill** (obeys `specs/MEETINGS_AND_DOCK.md` §3 & `intent/sessions/throw-and-picker.md#voice-icon-inside-compose`): uses the runtime's existing menu bar item + macOS orange mic dot! Supports **mute toggle (`set_mute`)** and scalar **audio level (`0.0..1.0`)** metering; survives `SteeryUI` crashes uninterrupted! |
| **Global Shortcuts, Dock, Gathering, WindowShots, Calendar, Access** | `BoxShortcut.swift` (`⇧⇧⇧` & hold-to-talk), `MacDock.swift` floating box, `Gather` (`MAC.md §3.3`), `MacWindowShots.swift`, `MacCalendar.swift`, `MacAccess.swift`, `MacAccessGuide.swift`, and `MacSetup` all live inside **`SteeryGuard.app`** (one app holds all TCC permissions; emits `os.hotkey_event` & `os.gather_and_calendar`). |
| **Window Restore, Logging & DX** | `os.kv_op` persists the **open window list** (scene IDs + payloads + frames) for clean relaunch restore. `SteeryUI` routes `os.Logger` entries through `sys.log`. Repo commits **`.lldbinit`** (`settings set target.process.stop-on-exec false`) and supports `#if DEBUG` **in-process Debug Guard mode** with IPC deadlines disabled (compile-time `#error` + CI gate forbid in Release). |

---

## 5. Unified IPC Protocol (`steery-guard-ipc/v1`) — Generated Single Source of Truth

Machine-readable schema (100% of ops closed with `additionalProperties: false`): [public-guard-ipc-v1.schema.json](public-guard-ipc-v1.schema.json).

### 5.1 Framing, Streaming & Bulk FD Passing

- **Single Source of Truth**: One Rust crate (`crates/steery-guard-ipc`) defines every message enum; `scripts/codegen-ipc.sh` generates both `public-guard-ipc-v1.schema.json` and Swift `SteeryGuardBridge` types (checked in CI for zero drift).
- **Control Frame Cap**: **`65,536` bytes (64 KiB)** max UTF-8 JSON frame (`[u32 BE len][JSON]`), preventing head-of-line blocking of typing or hover events.
- **General Stream Frames & Deadlines**:
  - Envelope: `{ v: 1, id: u64, kind: "req"|"res"|"evt"|"chunk"|"end"|"cancel"|"err", op, deadline_ms?, body }`.
  - Long responses/uploads stream via `chunk` (`{ seq, data_base64 }` <= 48 KiB raw) + `end` (`{ total_chunks, sha256 }`) and cancel cleanly via `cancel` (`{ reason }`).
  - `deadline_ms` (optional `u32`, `50..300000`, disabled in `#if DEBUG` in-process mode) bounds every RPC cleanly.
- **Bulk Read-Only FD Passing (`SCM_RIGHTS`)**: `net.blob_fetch` (images up to **12 MiB**, pages up to **16 MiB**) and `web.surface_render` tiles return a **pre-opened `O_RDONLY` unlinked file descriptor** via `SCM_RIGHTS` ancillary data alongside a tiny JSON metadata frame (`{ byte_size, sha256, mime }`) — zero base64 bloat, zero shared-memory ring needed!
- **Rich Error Body (`ErrorBody`)**: `{ code, message, detail?, shown?, retryable }` preserving user-facing `shown` copy and diagnostic `detail`.
  - Standard codes: `POLICY_DENIED`, `GESTURE_REQUIRED`, `UNKNOWN_URL_CANCELLED`, `BIOMETRIC_CANCELLED`, `BIOMETRIC_FAILED`, `UNDECRYPTABLE`, `BYOK_BLOCKS_HOSTED_JUDGE`, `SCHEMA_VIOLATION`, `QUOTA_EXCEEDED`, `SANDBOX_SELF_TEST_FAILED`, `OFFLINE`, `RATE_LIMITED`, `CANCELLED`, `TIMEOUT`, `NOT_FOUND`, `UPSTREAM`.

### 5.2 Complete 46-Op Inventory (`steery-guard-ipc/v1`)

| Namespace | Ops (46 Total — 100% Closed Schemas) | Key v2 Rules |
|---|---|---|
| **`sys.*` (7)** | `sys.launcher_ready`, `sys.guard_ready`, `sys.ping`, `sys.shutdown`, `sys.ui_navigate`, `sys.log`, `sys.focus_yield` | No self-reported `pid`/`role`/`self_test` from locked box; `sys.guard_ready` carries `tz`, `locale`, `languages`, `theme`, `saved_settings`. |
| **`net.*` (6)** | `net.catalog_call`, `net.sse_subscribe`, `net.sse_unsubscribe`, `net.sse_event`, `net.blob_fetch`, `net.auth_action` | Deny-by-default per-role op allowlist with audience classes; NO `allow_hosted_judge`; secret scrubber replaces secrets in responses with handles; `net.blob_fetch` uses `SCM_RIGHTS` RO FD (up to 16 MiB). |
| **`trust.*` (8)** | `trust.request_go_sign`, `trust.request_entry_cosign`, `trust.request_card_answer`, `trust.request_onboard_sign`, `trust.request_sealed_reveal`, `trust.request_secret_input`, `trust.request_member_message`, `trust.chain_and_recovery` | Accepts immutable IDs only; immediate Touch ID + 3-stage overlap watchdog + sanitized `localizedReason`; Guard Secret Entry Panel for all 8 password boxes; Touch ID mandatory before 24-word recovery phrase. |
| **`web.*` (5)** | `web.window_open`, `web.window_close`, `web.surface_render`, `web.surface_hover`, `web.surface_event` | One unified web picture surface (Mermaid, charts, visuals, inline pages) via `SCM_RIGHTS` RO FD + hover hit-testing + click opens `SteeryWebHost` window (or inline `EXHostViewController` if Day-1 probe passes). Meadow opens in browser. |
| **`os.*` (13)** | `os.paste_push`, `os.clipboard_write`, `os.open_url`, `os.pick_open_files`, `os.pick_save_file`, `os.open_terminal`, `os.full_control_toggle`, `os.audio_control`, `os.audio_event`, `os.gather_and_calendar`, `os.hotkey_event`, `os.kv_op`, `os.notify_badge` | **NO `os.clipboard_read`** (`os.paste_push` via `RegisterEventHotKey(Cmd+V)` only, skipping `ConcealedType`); per-host full-URL consent; Touch ID before Terminal; `com.apple.quarantine` on saved files; NO Recording Pill. |
| **`rt.*` (7)** | `rt.spawn_harness`, `rt.door_deliver_words`, `rt.door_event`, `rt.fs_read_transcript`, `rt.fs_apply_integration`, `rt.local_mcp`, `rt.update_status` | Path + Team ID harness pins (no `git`, `folder_id` only); single-use destination-bound `words_handle`; `{ driver, entry_id }` templates only; `O_NOFOLLOW_ANY`/`RESOLVE_BENEATH`; ANSI escape stripping; slow Guard update track. |

---

## 6. Confinement Profiles (macOS Seatbelt & Linux `execveat`/Landlock/`seccomp`) & Beta Gate

### 6.1 macOS Seatbelt Profiles (Empirically Calibrated on macOS 26.7.3)

1. **`gui-windowserver.sb` (`SteeryUI`, `dev.steery.ui.locked`)**:
   - **Whole-bundle read + Metal xattr**: Allows read/map on `/System/Library`, `/System/Volumes/Preboot/Cryptexes`, `/usr/lib`, `/usr/share`, `/Library/Apple`, `/Library/Fonts`, and the **entire `Steery.app` bundle (`APP_BUNDLE_DIR`)**, plus `(allow file-read-xattr ...)` on `/System/Library`, Cryptexes, and `APP_BUNDLE_DIR` (empirically required on macOS 27 Apple Silicon for compressed `AGXMetal*.metallib` shaders).
   - **Required Mach services** (empirically verified on macOS 26.7.3): `com.apple.windowserver.active`, `com.apple.CARenderServer`, `com.apple.fonts`, `com.apple.FontObjectsServer`, `com.apple.system.logger`, `com.apple.iohideventsystem`, `com.apple.tsm.uiserver`, `com.apple.inputmethodkit.launchagent`, **plus the 7 AppKit-launch services**: `com.apple.coreservices.launchservicesd`, `com.apple.CoreServices.coreservicesd`, `com.apple.coreservices.appleevents`, `com.apple.windowmanager.server`, `com.apple.window_proxies`, `com.apple.dock.server`, `com.apple.dock.fullscreen`, plus minimal `mach-register` for VoiceOver, drag-and-drop, and InputMethodKit.
   - **Explicit tail denies (last-match-wins)**: `network*`, `file-write*`, `ipc-posix-shm*`, `ipc-sysv*`, `signal (target others)`, `process-info* (target others)`, `file-read-data (HOME_DIR, /tmp, /private/tmp, /var/folders)`, `com.apple.lsd.mapdb`, `com.apple.lsd.modifydb`, `com.apple.lsd.open`, `com.apple.lsd.openurl`, `com.apple.pasteboard.1`, `com.apple.securityd`, `com.apple.SecurityServer`, `com.apple.secd`, `com.apple.WebKit*`, `com.apple.usernoted.client`, `com.apple.audio.*`, `com.apple.CalendarAgent`, and **`appleevent-send`** (denying AppleEvents to Finder, Terminal, and all other apps!).
   - **25-Probe Confinement Suite (21 baseline + 4 Review-1/2 additions)**: Adds probes for (22) screen capture (`SCShareableContent`/`CGWindowListCreateImage`), (23) fake input injection (`CGEventPost`), (24) window-list snooping (`CGWindowListCopyWindowInfo`), and (25) AppleEvents to Finder/Terminal + level-1000 Touch ID overlap detection!
   - **Pre-Split Gate & macOS Beta Plan**: Must pass all 25 probes + real SwiftUI launch across **macOS 15, 26, and 27** before Mac app split lands. Every macOS beta tests `gui-windowserver.sb`; if a future macOS ever removes `sandbox_init_with_parameters`, Guard fails over cleanly to a documented **Reduced-Lock App Sandbox** mode (loudly indicated in `steery guard status` and UI badge, never silently downgrading!).
2. **`strict-headless.sb` (`steery-engine`)**: Same strict deny baseline with **zero** GUI/Mach services allowed.

### 6.2 Linux 4-Layer Confinement Stack (`execveat` on Single Open FD)

Executed inside a fresh single-threaded public stub (`steery-linux-stub`) spawned via `execve` **before** any key is loaded into the child process:

1. **Sanitize Process**: Verify single thread (`/proc/self/status` `Threads: 1`), redirect FDs `0..2` to `/dev/null`, close all FDs except FD 3 (socketpair) and FD 5 (`O_RDONLY | O_CLOEXEC` open handle to SHA-256-verified `steery-engine` ELF), set **`prctl(PR_SET_DUMPABLE, 0)`**, `PR_SET_NO_NEW_PRIVS`.
2. **Layer 1 — Namespaces**: `unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWIPC)` (empty down `lo`). On Ubuntu 24.04 hosts with `kernel.apparmor_restrict_unprivileged_userns=1`, logs degraded Layer 1 honestly while Layers 2 & 3 stay mandatory (or fails closed under `STEERY_GUARD_REQUIRE_NETNS=1`).
3. **Layer 2 — Landlock LSM (`ABI v1–v5`)**: Read-only on `/usr/lib`, `/lib`, `/lib64`, `/etc/ld.so.cache` (with `LANDLOCK_ACCESS_FS_EXECUTE` **strictly omitted** from all non-system/writable dirs; zero write anywhere; zero read on `$HOME`, `/tmp`, `/dev/tpm*`). Adds `ABI v4+` empty TCP bind/connect denial on kernels ≥ 6.7.
4. **Layer 3 — Strict Allowlist `seccomp-bpf`**:
   - **Wrong architecture check**: `SECCOMP_RET_KILL_PROCESS` if `seccomp_data.arch != NATIVE_AUDIT_ARCH` (closes x32/compat-32 bypass!).
   - **Graceful glibc fallbacks**: Return **`ENOSYS`** (not `EPERM`!) for `clone3` and `openat2` so glibc cleanly falls back to allowed `clone(CLONE_THREAD)` / read-only `openat`.
   - **Required thread/signal syscalls**: `read`, `write`, `epoll_*`, `futex`, `mmap`/`mprotect`/`munmap`, `brk`, `clock_gettime`, `getrandom`, `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `sigaltstack`, `set_robust_list`, `rseq`, `sched_getaffinity`, `tgkill`, `exit`/`exit_group`, `fstat`, `close`.
   - **Conditional argument-filtered syscalls**:
     - `clone`: Allowed **ONLY** with `arg0_hi == 0`, required thread bits `CLONE_VM | CLONE_SIGHAND | CLONE_THREAD`, and zero disallowed bits (`!CLONE_THREAD_ALLOWED_FLAGS`), blocking `fork(SIGCHLD)`, `vfork`, `CLONE_PTRACE`, and all `CLONE_NEW*` namespace flags.
     - `recvmsg`: Allowed **ONLY** on `arg0 == 3 (IPC_FD)` (`arg0_hi == 0`) with `arg2` in `0 | MSG_CMSG_CLOEXEC` for receiving `SCM_RIGHTS` read-only FDs from Public Guard; rejected with `EPERM` on every other FD or flag.
     - `openat`: Allowed **ONLY** without `O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | __O_TMPFILE`.
     - One-shot `execveat`: Allowed **ONLY** when `arg0 == 5 (ENGINE_BIN_FD) && arg4 == AT_EMPTY_PATH`. Because FD 5 has **`O_CLOEXEC`**, the kernel atomically closes FD 5 during `execveat`, making any second `execveat` permanently impossible while preserving full native ELF debugging (`gdb`, `perf`, symbolized backtraces)!
   - **Blocked (`EPERM` / `KILL`)**: `socket`, `socketpair`, `connect`, `bind`, `listen`, `accept*`, `sendto`, `recvfrom`, `sendmsg`, non-IPC `recvmsg`, `execve`, `fork`, `vfork`, non-thread `clone`, `ptrace`, `process_vm_*`, `io_uring_setup`, `bpf`, `mount`, `shmget`, `shmat`, `memfd_create`, write-flagged `openat`.
5. **Self-Test & External Verification**: Stub runs local confinement probes, sends `sys.launcher_ready`, and invokes `execveat(5, "", ..., AT_EMPTY_PATH)`. Guard externally verifies `/proc/<pid>/status` (`Seccomp: 2`) and `/proc/<pid>/ns/net` before serving any IPC op.

### 6.3 Honest Mac App Store & iPhone (`iOS`) Boundaries (Outside v1 Proof)

- **`SteeryMacStore` (Mac App Store)** and **`Steery` (iPhone / iOS)** are explicitly outside the v1 Locked-Box proof (`store_outside_v1`).
- Both link the exact same audited Rust/UniFFI `steery-guard-core` library (OpenMLS E2EE, `trust_chain`, `SignedMemberMessage`, Touch ID / Face ID signing) and can be network-egress audited for encrypted wire payloads, but neither provides OS-enforced closed-UI confinement in v1. Security-strict teams use the notarized Developer ID Mac app (`Steery.dmg` / self-built Guard) and Linux runtime.

---

## 7. Customer-Agent 4-Step Verification Contract

Executable in < 3 minutes by any customer AI agent via `scripts/audit-agent-verify.sh` on a fresh clone of `github.com/steery-dev/guard` (verifiable from source today while shipped `Steery.dmg` and prebuilt `steery` CLI binaries roll into Public Guard Locked-Box packaging incrementally):

1. **Step 1 — Source Provenance, Deterministic `--locked` Build & Self-Built Enrollment**:
   - Clone `github.com/steery-dev/guard` with committed `Cargo.lock` and `rust-toolchain.toml`.
   - Run `scripts/build-guard-repro.sh --verify-determinism` (with `--with-mac` on macOS) to confirm deterministic `--locked` SHA-256 hashes and `build-provenance.json`, plus `steery-guard version --guard --json`, `steery-guard update self-verify --json` (2-of-N threshold root quorum, anti-rollback, clickable commit & Rekor links), and `steery-guard enroll-self-built --self-verify --json`.
   - Self-build and verify a local Guard bundle via `scripts/build-and-install-self-guard.sh --ad-hoc` and `scripts/verify-macos-macho.sh` (and, once packaged releases ship, verify `dev.steery.ui.locked` zero-entitlement isolation and Cosign/Rekor release attestations on `/Applications/Steery.app`).
2. **Step 2 — Static Audit of ~32k LOC Public Guard (+ Signed Drivers)**:
   - Confirms: (a) macOS Seatbelt profiles (`profiles/macos/*.sb`) and generated Linux seccomp allowlist (`profiles/linux/seccomp-allowlist.json`, verified byte-identical to `steery-guard codegen --seccomp-allowlist`); (b) zero closed-source crate dependencies (`steery-types`, `steery-server`) and zero keys/tokens/8-password-box inputs cross IPC; (c) deny-by-default audience op firewall + unknown-field default sealing + BYOK zero-plain gate; (d) non-activating WYSIWYS Touch ID + 3-stage overlap watchdog + sanitized `localizedReason`; (e) keyless `SteeryWebHost` with `isLockdownModeEnabled = true` + 5-rule fail-closed `WKContentRuleList` + SOCKSv5 blackhole; (f) zero `os.clipboard_read`, zero `git` in harness registry, templated integrations only.
3. **Step 3 — Live OS-Kernel Confinement & Mac Split Audit (`steery-guard audit --live --json`)**:
   - Runs live two-process macOS Seatbelt confinement + `SCM_RIGHTS` read-only FD handoff + unauthorized-op denial + Linux BPF VM (`x86_64`/`aarch64`) + Landlock ABI v1–v5 + FFI bridge + camelCase secret-scrubbing verification, alongside macOS `SteeryGuardHost`, `SteeryLauncher`, and `SteeryWebHost` self-verification.
4. **Step 4 — Live Strict/BYOK Zero-Knowledge Egress Proof (`steery-guard audit --egress --json`)**:
   - Runs `GuardRouter` in `GuardMode::StrictByok` against a local TCP loopback capture sink (optionally writing JSONL frames to `STEERY_GUARD_EGRESS_LOG` / `--egress-log <path>`), proving `DraftsImprove` fails closed with `ByokBlocksHostedJudge` (0 wire bytes), outside-workspace (`pages.put`) and operator-plain (`bugs.put`) ops fail closed without Guard sheets, unknown/content fields seal under AES-256-GCM before wire transmission (0 canary plaintext hits and 0 secret tokens on the wire, with round-trip decryption verified), and upstream response credentials scrub into `$guard_secret_handle` placeholders.

---

## 8. Updated `steery.dev/security` & "Ask Your Agent" Copy Outline

Calm, plain English, zero Weave jargon (`intent/principles/privacy-security.md#public-security-page-stays-concise-without-weave-jargon`), never calling PolyForm Shield 1.0.0 "open source".

### 8.1 Additive Sections for `site/security.html`

1. **"Don't take our word for it. Verify the Guard."**: Plain 2-sentence explainer (~32k LOC verifiable source-available Public Guard under PolyForm Shield 1.0.0; one Guard per Mac; closed UI/engine confined in a kernel Locked Box; links to GitHub, self-build guide, and 4-step audit).
2. **"Ask your agent to audit Steery."**: One-click copyable prompt for Claude Code, Codex, or Gemini running Steps 1–4 above.
3. **"What is proven — and honest limits."**:

| Verified Claim (Developer ID Mac & Linux, Strict/BYOK Mode) | Honest Limit (Stated Openly) |
|---|---|
| **Zero plaintext reaches Steery servers or RAM in Strict / BYOK mode.** | **Default hosted-judge mode** briefly reads bounded checked text in Steery RAM without storing it; turn on **Bring Your Own Model Key (BYOK)** for strict zero-trust. |
| **Verify our binary hash or build your own Guard from source** under PolyForm Shield 1.0.0, with opt-in manual Guard update approval showing git commit & Rekor attestations. | **Mac App Store & iPhone** are outside the v1 Locked-Box proof (OS sandbox limits); use our notarized direct Mac download (`Steery.dmg`) or self-built Guard for full kernel confinement. |
| **25/25 covert exits blocked by the OS kernel** (network, WebRTC/STUN DNS, disk writes, Keychain, Pasteboard, AppleEvents, screen capture, fake input, Touch ID overlay). | **Closed code can still influence live coding agents** via tool responses/notes (logged by Guard); hardware Touch ID / Face ID enforcement on protected credentials and production rules remains the cryptographic stop-gate. |
| **All 8 secret fields, Touch ID sheets, and `Cmd+V` paste are owned by Public Guard** — closed UI never touches passwords, keys, tokens, or silent clipboard reads. | **Full Control (passwordless `sudo`)** disables local confinement guarantees; **signed `steery-driver-*` helpers** run outside the box and are audited alongside Public Guard. |

---

## 9. Implementation Rollout Plan

1. **PG-0 (Prerequisite)**: Rotate all release signing certificates/API keys outside git before publishing fresh `github.com/steery-dev/guard`.
2. **PG-1 (First Code Slice — Starting Now)**: Build clean, zero-cycle `crates/steery-guard-ipc` (canonical 46-op Rust enum, `SignedMemberMessage`, single-use destination-bound `words_handle`, deny-by-default audience op allowlist, 64 KiB frame codec, deterministic `specs/public-guard-ipc-v1.schema.json` + Swift codegen) + foundational `crates/steery-guard-core` (~20k LOC clean Guard core + UniFFI border) + `specs/WORKSPACES.md` update.
3. **PG-2 (Empirical Mac Sandbox & WebKit Gate)**: Verify updated `gui-windowserver.sb` (whole-bundle read + 7 required `mach-lookup`s + AppleEvents deny + 25 probes across macOS 15/26/27), verify `SteeryWebHost` with `isLockdownModeEnabled = true` (0 UDP / 0 DNS), and run the **1-day `EXHostViewController` inline Guard web view probe**.
4. **PG-3 (Rust Runtime & CLI Locked Box)**: Wire `SteeryGuard` + locked `steery-engine` on macOS (`strict-headless.sb`) and Linux (`steery-linux-stub` + `execveat` + Landlock + `seccomp` + `PR_SET_DUMPABLE=0`), templated integrations, `folder_id` harness registry (no `git`), `O_NOFOLLOW_ANY`/`RESOLVE_BENEATH`, ANSI stripping, and `steery guard audit --live`.
5. **PG-4 (Unified ONE-Guard Mac App Split)**: Move `BoxShortcut`, `MacAccess`, `MacWindowShots`, `Gather`, `MacDock`, `Dictation`/`MacMeetingAudio`, `MacCalendar`, `TerminalOpen` (Touch ID), `ShareMac`, Guard Secret Entry Panel (all 8 password boxes), overlay-proof Touch ID sheet, `RegisterEventHotKey(Cmd+V)` push paste, per-host URL consent, crash recovery window, and PID-1000 `SteeryLauncher` → `execve(dev.steery.ui.locked)`.
6. **PG-5 (Updates, Self-Build, Audit Runner & `steery.dev/security`)**: Ship slow Guard update track (2-of-N threshold root signing, default verified + opt-in manual approval with git commit & Rekor links), `self_built_device` chain class, `scripts/audit-agent-verify.sh`, and updated `site/security.html`.
