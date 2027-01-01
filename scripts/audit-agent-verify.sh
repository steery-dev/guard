#!/usr/bin/env bash
# 4-Step Customer-Agent Verification Runner for Steery Public Guard (PolyForm Shield 1.0.0).
# Implements specs/PUBLIC_GUARD.md §7 and the "Ask your agent to audit Steery" contract.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_PATH=""
AS_JSON=0
SKIP_BUILD=0
TMP_SECCOMP=""

cleanup() {
  if [ -n "${TMP_SECCOMP:-}" ]; then
    rm -f "$TMP_SECCOMP"
  fi
}
trap cleanup EXIT

run_capture_json() {
  local out=""
  out="$("$@" 2>/dev/null)" || true
  if [ -z "$out" ]; then
    echo '{"verdict":"FAILED","error":"command produced no JSON output"}'
  else
    printf '%s\n' "$out"
  fi
}

while [ $# -gt 0 ]; do
  case "$1" in
    --app) APP_PATH="$2"; shift 2 ;;
    --json) AS_JSON=1; shift ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    -h|--help)
      echo "Usage: $0 [--app /Applications/Steery.app] [--skip-build] [--json]"
      exit 0
      ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
done

SWIFT_PKG=""
if [ -f "$ROOT/apps/apple/SteeryGuardBridge/Package.swift" ]; then
  SWIFT_PKG="$ROOT/apps/apple/SteeryGuardBridge"
elif [ -f "$ROOT/apple/Package.swift" ]; then
  SWIFT_PKG="$ROOT/apple"
fi

PROFILES_DIR="$ROOT/crates/steery-guard-sandbox/profiles/macos"
[ -d "$PROFILES_DIR" ] || PROFILES_DIR="$ROOT/profiles/macos"

SECCOMP_JSON="$ROOT/crates/steery-guard-sandbox/profiles/linux/seccomp-allowlist.json"
[ -f "$SECCOMP_JSON" ] || SECCOMP_JSON="$ROOT/profiles/linux/seccomp-allowlist.json"

if [ ! -f "$ROOT/Cargo.lock" ]; then
  echo "FAIL: $ROOT/Cargo.lock is missing; verifiable builds require a committed Cargo.lock" >&2
  exit 1
fi

if [ "$SKIP_BUILD" != "1" ]; then
  (cd "$ROOT" && cargo build --locked -p steery-guard-core -p steery-guard-bin >/dev/null 2>&1)
  if [ "$(uname -s)" = "Darwin" ] && [ -x "$ROOT/target/debug/steery-guard" ]; then
    codesign --force --sign - --options runtime "$ROOT/target/debug/steery-guard" >/dev/null 2>&1
  fi
fi

GUARD_BIN="$ROOT/target/debug/steery-guard"
[ -x "$GUARD_BIN" ] || GUARD_BIN="$ROOT/target/release/steery-guard"
if [ ! -x "$GUARD_BIN" ]; then
  echo "steery-guard binary missing; run without --skip-build" >&2
  exit 1
fi

# ── Step 1: Provenance, Signing & Binary-to-Source Identity ──────────────────
IS_MACOS=0
if [ "$(uname -s)" = "Darwin" ]; then
  IS_MACOS=1
fi

STEP1_VERSION="$(run_capture_json "$GUARD_BIN" version --guard --json)"
STEP1_UPDATE="$(run_capture_json "$GUARD_BIN" update self-verify --json)"
STEP1_ENROLL="$(run_capture_json "$GUARD_BIN" enroll-self-built --self-verify --json)"
STEP1_MACHO='{"verdict":"SKIPPED_NON_MACOS"}'
if [ "$IS_MACOS" = "1" ]; then
  TARGET_VERIFY="${APP_PATH:-$GUARD_BIN}"
  STEP1_MACHO="$(run_capture_json "$ROOT/scripts/verify-macos-macho.sh" "$TARGET_VERIFY" --json)"
fi

# ── Step 2: Static Audit of Public Guard Surface ─────────────────────────────
STATIC_OK=true
STATIC_NOTES=()

# 2a. Zero closed-crate dependencies (steery-types, steery-core, steery-server) in all 5 Guard crates
if grep -qE '(^|[^a-zA-Z0-9_-])(steery-types|steery-core|steery-server)([^a-zA-Z0-9_-]|$)' \
  "$ROOT/crates/steery-trust-core/Cargo.toml" \
  "$ROOT/crates/steery-guard-ipc/Cargo.toml" \
  "$ROOT/crates/steery-guard-core/Cargo.toml" \
  "$ROOT/crates/steery-guard-sandbox/Cargo.toml" \
  "$ROOT/crates/steery-guard-bin/Cargo.toml"; then
  STATIC_OK=false
  STATIC_NOTES+=("closed monorepo dependency found in public guard crate manifests")
fi

# 2b. Zero os.clipboard_read, zero allow_hosted_judge, and zero nonexistent secrets.put in IPC schema
SCHEMA_FILE="$ROOT/specs/public-guard-ipc-v1.schema.json"
if [ -f "$SCHEMA_FILE" ]; then
  if grep -qE '"os\.clipboard_read"|"allow_hosted_judge"|"secrets\.put"' "$SCHEMA_FILE"; then
    STATIC_OK=false
    STATIC_NOTES+=("forbidden os.clipboard_read, allow_hosted_judge, or legacy secrets.put found in schema")
  fi
fi

# 2c. Seatbelt profiles explicitly deny network*, file-write*, appleevent-send, pasteboard, lsd.openurl, securityd
for req_deny in "(deny network*)" "(deny file-write*)" "(deny appleevent-send)" "com.apple.pasteboard.1" "com.apple.lsd.openurl" "com.apple.securityd"; do
  if ! grep -Fq "$req_deny" "$PROFILES_DIR/gui-windowserver.sb"; then
    STATIC_OK=false
    STATIC_NOTES+=("gui-windowserver.sb missing $req_deny")
  fi
done

# 2d. WebKit airlock enforces Lockdown Mode + 5 separate rules + non-failover SOCKSv5 blackhole + WKNavigationDelegate/WKUIDelegate
AIRLOCK_SWIFT="$SWIFT_PKG/Sources/SteeryWebHost/LockdownWebAirlock.swift"
if [ -f "$AIRLOCK_SWIFT" ]; then
  if ! grep -Fq "isLockdownModeEnabled = true" "$AIRLOCK_SWIFT" \
    || ! grep -Fq "allowFailover = false" "$AIRLOCK_SWIFT" \
    || ! grep -Fq "invalidBlackholePort" "$AIRLOCK_SWIFT" \
    || ! grep -Fq "WKNavigationDelegate" "$AIRLOCK_SWIFT" \
    || ! grep -Fq "WKUIDelegate" "$AIRLOCK_SWIFT"; then
    STATIC_OK=false
    STATIC_NOTES+=("LockdownWebAirlock missing isLockdownModeEnabled, allowFailover=false, fail-closed invalidBlackholePort, WKNavigationDelegate, or WKUIDelegate")
  fi
fi

# 2d1. SteeryLauncher closes all FDs >= 4 (never capped at 255) and uses POSIX_SPAWN_CLOEXEC_DEFAULT + waitpid reap in self-probes
LAUNCHER_SWIFT="$SWIFT_PKG/Sources/SteeryLauncher/main.swift"
if [ -f "$LAUNCHER_SWIFT" ]; then
  if grep -F "4..<256" "$LAUNCHER_SWIFT" >/dev/null \
    || ! grep -F "closeFDs(from: 4)" "$LAUNCHER_SWIFT" >/dev/null \
    || ! grep -F "POSIX_SPAWN_CLOEXEC_DEFAULT" "$LAUNCHER_SWIFT" >/dev/null \
    || ! grep -F "waitpid(" "$LAUNCHER_SWIFT" >/dev/null; then
    STATIC_OK=false
    STATIC_NOTES+=("SteeryLauncher must avoid 4..<256 FD cap and enforce closeFDs(from: 4), POSIX_SPAWN_CLOEXEC_DEFAULT, and waitpid reap")
  fi
fi

# 2d1b. GuardURLConsentSheet requires explicit consent for closed-box or strict-mode steery:// URLs
URL_CONSENT_SWIFT="$SWIFT_PKG/Sources/SteeryGuardUI/GuardURLConsentSheet.swift"
if [ -f "$URL_CONSENT_SWIFT" ]; then
  if ! grep -F "constructedByClosedBox || strictMode" "$URL_CONSENT_SWIFT" >/dev/null; then
    STATIC_OK=false
    STATIC_NOTES+=("GuardURLConsentSheet must check constructedByClosedBox || strictMode before allowing steery:// URLs")
  fi
fi

# 2d1c. WindowOverlapWatchdog verifies all system owners strictly via Darwin.proc_pidpath (no string-only
#       allowedSystemOwners) and excludes ONLY targetWindowNumber (never skipping all ownerPID == selfPID).
WATCHDOG_SWIFT="$SWIFT_PKG/Sources/SteeryGuardUI/WindowOverlapWatchdog.swift"
if [ -f "$WATCHDOG_SWIFT" ]; then
  if grep -F "allowedSystemOwners" "$WATCHDOG_SWIFT" >/dev/null \
    || grep -F "ownerPID == selfPID" "$WATCHDOG_SWIFT" >/dev/null \
    || ! grep -F "Darwin.proc_pidpath" "$WATCHDOG_SWIFT" >/dev/null \
    || ! grep -F "allowedSystemExecutablePaths" "$WATCHDOG_SWIFT" >/dev/null \
    || ! grep -F "isVerifiedSystemOwner" "$WATCHDOG_SWIFT" >/dev/null \
    || ! grep -F "targetWindowNumber" "$WATCHDOG_SWIFT" >/dev/null \
    || ! grep -F "findOverlappingHit" "$WATCHDOG_SWIFT" >/dev/null; then
    STATIC_OK=false
    STATIC_NOTES+=("WindowOverlapWatchdog must reject string-only allowedSystemOwners, avoid ownerPID == selfPID skips, and verify system owners via Darwin.proc_pidpath while excluding only targetWindowNumber")
  fi
fi

# 2d1d. Guard interactive sheets (Touch ID, Secret Entry, URL Consent, Update Approval) enforce shared single-flight serialization
TOUCHID_SWIFT="$SWIFT_PKG/Sources/SteeryGuardUI/TouchIDConfirmationSheet.swift"
SECRET_PANEL_SWIFT="$SWIFT_PKG/Sources/SteeryGuardUI/GuardSecretEntryPanel.swift"
UPDATE_SHEET_SWIFT="$SWIFT_PKG/Sources/SteeryGuardUI/GuardUpdateApprovalSheet.swift"
SHEET_GATE_SWIFT="$SWIFT_PKG/Sources/SteeryGuardUI/GuardInteractiveSheetGate.swift"
if [ -f "$TOUCHID_SWIFT" ]; then
  if [ ! -f "$SHEET_GATE_SWIFT" ] \
    || ! grep -F "sheetGate.tryAcquire(.touchID)" "$TOUCHID_SWIFT" >/dev/null \
    || ! grep -F "sheetGate.tryAcquire(.secretEntry)" "$SECRET_PANEL_SWIFT" >/dev/null \
    || ! grep -F "sheetGate.tryAcquire(.urlConsent)" "$URL_CONSENT_SWIFT" >/dev/null \
    || ! grep -F "sheetGate.tryAcquire(.updateApproval)" "$UPDATE_SHEET_SWIFT" >/dev/null; then
    STATIC_OK=false
    STATIC_NOTES+=("Guard interactive sheets must enforce shared GuardInteractiveSheetGate single-flight serialization")
  fi
fi

# 2d2. GuardDaemonHost, GuardIpcTransport, and Rust steery-guard-bin::run_serve enforce staged atomic 0600 bind
#      (no process-global umask), S_IFSOCK/0700 checks, peer UID verification, fail-closed verify_peer_confinement,
#      frameInfo validation, prior navigation continuation cancellation, and O_NOFOLLOW + st_ino RO FD staging.
DAEMON_HOST_SWIFT="$SWIFT_PKG/Sources/SteeryGuardHost/GuardDaemonHost.swift"
if [ -f "$DAEMON_HOST_SWIFT" ]; then
  if grep -F "umask(" "$DAEMON_HOST_SWIFT" >/dev/null \
    || grep -F "URLSession" "$DAEMON_HOST_SWIFT" >/dev/null \
    || grep -F "verified-local-chain" "$DAEMON_HOST_SWIFT" >/dev/null \
    || grep -F 'answerPayload["response"] = preSigned' "$DAEMON_HOST_SWIFT" >/dev/null \
    || grep -F 'req.body["content_sha256"]?.stringValue' "$DAEMON_HOST_SWIFT" >/dev/null \
    || grep -F 'req.body["action_hash"]?.stringValue' "$DAEMON_HOST_SWIFT" >/dev/null \
    || grep -F 'req.body["stance"]?.stringValue' "$DAEMON_HOST_SWIFT" >/dev/null \
    || grep -F 'fallbackCanonical' "$DAEMON_HOST_SWIFT" >/dev/null \
    || grep -F 'source != "user_click_rendered"' "$DAEMON_HOST_SWIFT" >/dev/null \
    || ! grep -F "fetchVerifiedCard(" "$DAEMON_HOST_SWIFT" >/dev/null \
    || ! grep -F "expectedChainHead: chainHead" "$DAEMON_HOST_SWIFT" >/dev/null \
    || ! grep -F "self.touchID.requestApproval(" "$DAEMON_HOST_SWIFT" >/dev/null \
    || ! grep -F "isGuardVerifiedURL(" "$DAEMON_HOST_SWIFT" >/dev/null \
    || ! grep -F "bindUnixSocket" "$DAEMON_HOST_SWIFT" >/dev/null \
    || ! grep -F "safeUnlinkOwnedSocket" "$DAEMON_HOST_SWIFT" >/dev/null \
    || grep -F "Darwin.unlink(socketPath)" "$DAEMON_HOST_SWIFT" >/dev/null \
    || ! grep -F "peerEffectiveUID" "$DAEMON_HOST_SWIFT" >/dev/null \
    || ! grep -F "verifyPeerSocketConfinement" "$DAEMON_HOST_SWIFT" >/dev/null \
    || ! grep -F "peerIdentityVerified" "$DAEMON_HOST_SWIFT" >/dev/null \
    || ! grep -F "SteeryGuardEgressClient" "$DAEMON_HOST_SWIFT" >/dev/null \
    || ! grep -F "sealCardAnswer" "$DAEMON_HOST_SWIFT" >/dev/null; then
    STATIC_OK=false
    STATIC_NOTES+=("GuardDaemonHost must avoid umask(), URLSession, pre-signed response pass-through, and fabricated chain heads while enforcing bindUnixSocket, peerEffectiveUID, verifyPeerSocketConfinement, peerIdentityVerified, sealCardAnswer, and SteeryGuardEgressClient")
  fi
fi
GUARD_BIN_MAIN="$ROOT/crates/steery-guard-bin/src/main.rs"
if [ -f "$GUARD_BIN_MAIN" ]; then
  if ! grep -Fq "bind_guard_socket_atomic" "$GUARD_BIN_MAIN" \
    || ! grep -Fq "S_IFSOCK" "$GUARD_BIN_MAIN" \
    || ! grep -Fq "validate_peer_uid" "$GUARD_BIN_MAIN" \
    || grep -E 'let _ =.*verify_peer_(socket_)?confinement' "$GUARD_BIN_MAIN" >/dev/null \
    || ! grep -Fq "verify_peer_socket_confinement" "$GUARD_BIN_MAIN" \
    || ! grep -Fq "peer_identity_verified" "$GUARD_BIN_MAIN" \
    || ! grep -Fq "network_blocked_by_kernel" "$GUARD_BIN_MAIN" \
    || ! grep -Fq "MAX_CONCURRENT_PEERS" "$GUARD_BIN_MAIN" \
    || ! grep -Fq "set_read_timeout" "$GUARD_BIN_MAIN" \
    || ! grep -Fq "set_write_timeout" "$GUARD_BIN_MAIN"; then
    STATIC_OK=false
    STATIC_NOTES+=("steery-guard-bin run_serve missing atomic 0600/S_IFSOCK bind, peer UID check, fail-closed verify_peer_socket_confinement + peer_identity_verified, concurrent peer cap, or IO timeouts")
  fi
fi
GUARD_CORE_CONFINEMENT="$ROOT/crates/steery-guard-core/src/confinement.rs"
if [ -f "$GUARD_CORE_CONFINEMENT" ]; then
  if ! grep -F "LOCAL_PEERTOKEN" "$GUARD_CORE_CONFINEMENT" >/dev/null \
    || ! grep -F "sandbox_check_by_audit_token" "$GUARD_CORE_CONFINEMENT" >/dev/null \
    || ! grep -F "csops_audittoken" "$GUARD_CORE_CONFINEMENT" >/dev/null \
    || ! grep -F "MACOS_REQUIRED_CS_FLAGS" "$GUARD_CORE_CONFINEMENT" >/dev/null \
    || ! grep -F "kSecCodeInfoMainExecutable" "$GUARD_CORE_CONFINEMENT" >/dev/null \
    || grep -F "SecCodeCopyPath" "$GUARD_CORE_CONFINEMENT" >/dev/null \
    || ! grep -F "HOME/.ssh" "$GUARD_CORE_CONFINEMENT" >/dev/null \
    || ! grep -F "SecCodeCopyGuestWithAttributes" "$GUARD_CORE_CONFINEMENT" >/dev/null \
    || ! grep -F "file-write-data" "$GUARD_CORE_CONFINEMENT" >/dev/null \
    || ! grep -F "process-exec*" "$GUARD_CORE_CONFINEMENT" >/dev/null \
    || ! grep -F "appleevent-send" "$GUARD_CORE_CONFINEMENT" >/dev/null \
    || ! grep -F "NoNewPrivs:" "$GUARD_CORE_CONFINEMENT" >/dev/null \
    || ! grep -F "TracerPid:" "$GUARD_CORE_CONFINEMENT" >/dev/null \
    || ! grep -F "LD_PRELOAD=" "$GUARD_CORE_CONFINEMENT" >/dev/null \
    || ! grep -F "/proc/{pid}/exe" "$GUARD_CORE_CONFINEMENT" >/dev/null; then
    STATIC_OK=false
    STATIC_NOTES+=("steery-guard-core confinement.rs missing audit_token multi-predicate Seatbelt+HOME/.ssh checks, csops_audittoken Hardened Runtime flags, kSecCodeInfoMainExecutable, Linux NoNewPrivs+TracerPid:0+LD_PRELOAD check, or /proc/<pid>/exe SHA-256 verification")
  fi
fi
REPRO_SH="$ROOT/scripts/build-guard-repro.sh"
if [ -f "$REPRO_SH" ] && ! grep -F -- "--options runtime" "$REPRO_SH" >/dev/null; then
  STATIC_OK=false
  STATIC_NOTES+=("scripts/build-guard-repro.sh must sign macOS binaries with --options runtime")
fi
GUARD_BIN_ROUTER="$ROOT/crates/steery-guard-bin/src/router.rs"
if [ -f "$GUARD_BIN_ROUTER" ]; then
  if ! grep -F '"--verify"' "$GUARD_BIN_ROUTER" >/dev/null \
    || ! grep -F '"--strict"' "$GUARD_BIN_ROUTER" >/dev/null \
    || ! grep -F "anchor apple generic" "$GUARD_BIN_ROUTER" >/dev/null \
    || ! grep -F "subject.OU" "$GUARD_BIN_ROUTER" >/dev/null \
    || ! grep -F "O_NOFOLLOW_ANY" "$GUARD_BIN_ROUTER" >/dev/null \
    || grep -F "TeamIdentifier=" "$GUARD_BIN_ROUTER" >/dev/null \
    || ! grep -F "env_clear()" "$GUARD_BIN_ROUTER" >/dev/null \
    || ! grep -F "reap_child" "$GUARD_BIN_ROUTER" >/dev/null \
    || grep -F "req.source != UrlSource::UserClickRendered" "$GUARD_BIN_ROUTER" >/dev/null \
    || ! grep -F "is_guard_verified_url(" "$GUARD_BIN_ROUTER" >/dev/null \
    || grep -F 'let launcher = "xdg-open"' "$GUARD_BIN_ROUTER" >/dev/null; then
    STATIC_OK=false
    STATIC_NOTES+=("steery-guard-bin router.rs missing Apple root + subject.OU codesign requirement, O_NOFOLLOW_ANY, env_clear/reap_child, Guard-verified os.open_url enforcement, or absolute xdg-open path")
  fi
fi
GUARD_IPC_URL_POLICY="$ROOT/crates/steery-guard-ipc/src/url_policy.rs"
if [ -f "$GUARD_IPC_URL_POLICY" ]; then
  if grep -F '"steery" | "x-apple.systempreferences"' "$GUARD_IPC_URL_POLICY" >/dev/null \
    || ! grep -F "is_guard_verified_url" "$GUARD_IPC_URL_POLICY" >/dev/null \
    || ! grep -F 'scheme == "x-apple.systempreferences" || scheme == "slack"' "$GUARD_IPC_URL_POLICY" >/dev/null; then
    STATIC_OK=false
    STATIC_NOTES+=("steery-guard-ipc url_policy.rs must require consent for x-apple.systempreferences/slack and enforce bounded Guard-verified URL membership")
  fi
fi
VERIFY_MACHO_SH="$ROOT/scripts/verify-macos-macho.sh"
if [ -f "$VERIFY_MACHO_SH" ]; then
  if ! grep -F "anchor apple generic" "$VERIFY_MACHO_SH" >/dev/null \
    || ! grep -F "subject.OU" "$VERIFY_MACHO_SH" >/dev/null \
    || ! grep -F '^[A-Z0-9]{10}$' "$VERIFY_MACHO_SH" >/dev/null; then
    STATIC_OK=false
    STATIC_NOTES+=("verify-macos-macho.sh missing strict [A-Z0-9]{10} Team ID validation or Apple root + leaf subject.OU codesign requirement")
  fi
fi
GUARD_CORE_CRYPTO="$ROOT/crates/steery-guard-core/src/crypto.rs"
if [ -f "$GUARD_CORE_CRYPTO" ]; then
  if ! grep -F "validate_field_key" "$GUARD_CORE_CRYPTO" >/dev/null \
    || ! grep -F "MAX_SEALED_OBJECT_KEYS" "$GUARD_CORE_CRYPTO" >/dev/null; then
    STATIC_OK=false
    STATIC_NOTES+=("steery-guard-core crypto.rs missing bounded validate_field_key or MAX_SEALED_OBJECT_KEYS cap")
  fi
fi
GUARD_CORE_EGRESS="$ROOT/crates/steery-guard-core/src/egress.rs"
if [ -f "$GUARD_CORE_EGRESS" ]; then
  if ! grep -F "is_loopback_url" "$GUARD_CORE_EGRESS" >/dev/null \
    || ! grep -F "env_clear()" "$GUARD_CORE_EGRESS" >/dev/null \
    || ! grep -F '"-q"' "$GUARD_CORE_EGRESS" >/dev/null \
    || ! grep -F "parse_uncompressed_sec1_p256" "$GUARD_CORE_EGRESS" >/dev/null \
    || ! grep -F "validate_sealed_zk_field" "$GUARD_CORE_EGRESS" >/dev/null \
    || ! grep -F "validate_p256_der_signature_b64" "$GUARD_CORE_EGRESS" >/dev/null \
    || ! grep -F "MAX_CARD_ANSWER_FILES" "$GUARD_CORE_EGRESS" >/dev/null \
    || ! grep -F "ALLOWED_CARD_ACTION_KINDS" "$GUARD_CORE_EGRESS" >/dev/null \
    || ! grep -F "validate_and_summarize_card_action" "$GUARD_CORE_EGRESS" >/dev/null \
    || ! grep -F "resolve_card_title_for_display" "$GUARD_CORE_EGRESS" >/dev/null \
    || grep -F "wait_with_output()" "$GUARD_CORE_EGRESS" >/dev/null \
    || grep -F 'let curl_bin = "curl"' "$GUARD_CORE_EGRESS" >/dev/null; then
    STATIC_OK=false
    STATIC_NOTES+=("steery-guard-core egress.rs missing loopback HTTP guard, curl -q/env_clear, streaming cap, P-256/WRK_e card-answer verification, payload_signature/files bounds, or absolute curl path")
  fi
fi
if [ -f "$AIRLOCK_SWIFT" ]; then
  if ! grep -Fq "frameInfo.isMainFrame" "$AIRLOCK_SWIFT" || ! grep -Fq "frameInfo.request.url" "$AIRLOCK_SWIFT"; then
    STATIC_OK=false
    STATIC_NOTES+=("LockdownWebAirlock userContentController missing frameInfo.isMainFrame or frameInfo.request.url validation")
  fi
fi
SURFACE_SWIFT="$SWIFT_PKG/Sources/SteeryWebHost/UnifiedPictureTileSurface.swift"
if [ -f "$SURFACE_SWIFT" ]; then
  if ! grep -Fq "CancellationError()" "$SURFACE_SWIFT"; then
    STATIC_OK=false
    STATIC_NOTES+=("UnifiedPictureTileSurface missing prior navigation continuation cancellation on re-render")
  fi
fi
IPC_TRANSPORT_SWIFT="$SWIFT_PKG/Sources/SteeryGuardIPC/GuardIpcTransport.swift"
if [ ! -f "$IPC_TRANSPORT_SWIFT" ]; then
  STATIC_OK=false
  STATIC_NOTES+=("GuardIpcTransport missing at Sources/SteeryGuardIPC/GuardIpcTransport.swift")
else
  if grep -Fq "umask(" "$IPC_TRANSPORT_SWIFT" \
    || ! grep -Fq "Darwin.rename" "$IPC_TRANSPORT_SWIFT" \
    || ! grep -Fq "S_IFSOCK" "$IPC_TRANSPORT_SWIFT" \
    || ! grep -Fq "O_NOFOLLOW" "$IPC_TRANSPORT_SWIFT" \
    || ! grep -Fq "st_ino" "$IPC_TRANSPORT_SWIFT" \
    || ! grep -Fq "maxDrainCmsgFDs" "$IPC_TRANSPORT_SWIFT" \
    || ! grep -Fq "drainScmRightsControlBuffer" "$IPC_TRANSPORT_SWIFT" \
    || ! grep -Fq "safeUnlinkOwnedSocket" "$IPC_TRANSPORT_SWIFT" \
    || ! grep -Fq "peerEffectiveUID" "$IPC_TRANSPORT_SWIFT"; then
    STATIC_OK=false
    STATIC_NOTES+=("GuardIpcTransport must avoid process-global umask() and enforce staged atomic rename, S_IFSOCK, O_NOFOLLOW, fstat st_ino, 32-FD SCM_RIGHTS draining, safeUnlinkOwnedSocket, and peerEffectiveUID")
  fi
fi

# 2e. Zero raw SecureField in closed SteeryKit outside GuardLockedUIAdapter.swift (when in monorepo)
if [ -d "$ROOT/apps/apple/Sources/SteeryKit" ]; then
  RAW_SEC="$(grep -rn "SecureField(" "$ROOT/apps/apple/Sources/SteeryKit" | grep -v "GuardLockedUIAdapter.swift" || true)"
  if [ -n "$RAW_SEC" ]; then
    STATIC_OK=false
    STATIC_NOTES+=("raw SecureField remaining in closed SteeryKit")
  fi
fi

# 2f. HarnessRegistry forbids `git`
if ! grep -Fq '"git"' "$ROOT/crates/steery-guard-core/src/confinement.rs"; then
  STATIC_OK=false
  STATIC_NOTES+=("HarnessRegistry missing explicit git prohibition")
fi

# 2g. Exported Linux seccomp allowlist exists and matches `steery-guard codegen --seccomp-allowlist` byte-for-byte
if [ ! -f "$SECCOMP_JSON" ]; then
  STATIC_OK=false
  STATIC_NOTES+=("profiles/linux/seccomp-allowlist.json missing")
else
  TMP_SECCOMP="$(mktemp)"
  if ! "$GUARD_BIN" codegen --seccomp-allowlist "$TMP_SECCOMP"; then
    STATIC_OK=false
    STATIC_NOTES+=("steery-guard codegen --seccomp-allowlist failed")
  elif ! cmp -s "$SECCOMP_JSON" "$TMP_SECCOMP"; then
    STATIC_OK=false
    STATIC_NOTES+=("profiles/linux/seccomp-allowlist.json drifted from steery-guard-sandbox generator")
  fi
  rm -f "$TMP_SECCOMP"
  TMP_SECCOMP=""
fi

# ── Step 3: Live OS-Kernel Confinement & Mac Split Audit ─────────────────────
STEP3_RUST="$(run_capture_json "$GUARD_BIN" audit --live --json)"
if [ "$IS_MACOS" = "1" ]; then
  STEP3_HOST='{"verdict":"FAILED","error":"steery-guard-host missing or not built"}'
  STEP3_LAUNCHER='{"verdict":"FAILED","error":"steery-launcher missing or not built"}'
  STEP3_WEB='{"verdict":"FAILED","error":"steery-web-host missing or not built"}'
  if [ -n "$SWIFT_PKG" ] && [ -f "$ROOT/target/debug/libsteery_guard_core.a" ]; then
    if [ "$SKIP_BUILD" != "1" ]; then
      swift build --package-path "$SWIFT_PKG" -Xlinker "$ROOT/target/debug/libsteery_guard_core.a" >/dev/null 2>&1 || true
    fi
    BINDIR="$(swift build --package-path "$SWIFT_PKG" --show-bin-path 2>/dev/null || true)"
    if [ -n "$BINDIR" ] && [ -x "$BINDIR/steery-guard-host" ] && [ -x "$BINDIR/steery-launcher" ] && [ -x "$BINDIR/steery-web-host" ]; then
      if [ "$SKIP_BUILD" != "1" ]; then
        for b in steery-guard-host steery-launcher steery-web-host; do
          codesign --force --sign - --options runtime "$BINDIR/$b" >/dev/null 2>&1 || true
        done
      fi
      STEP3_HOST="$(run_capture_json "$BINDIR/steery-guard-host" --self-verify)"
      STEP3_LAUNCHER="$(run_capture_json "$BINDIR/steery-guard-host" --verify-launcher "$BINDIR/steery-launcher" "$PROFILES_DIR/gui-windowserver.sb")"
      STEP3_WEB="$(run_capture_json "$BINDIR/steery-web-host" --self-verify)"
    fi
  fi
else
  STEP3_HOST='{"verdict":"SKIPPED_NON_MACOS"}'
  STEP3_LAUNCHER='{"verdict":"SKIPPED_NON_MACOS"}'
  STEP3_WEB='{"verdict":"SKIPPED_NON_MACOS"}'
fi

# ── Step 4: Live Strict/BYOK Zero-Knowledge Egress Proof ─────────────────────
STEP4_EGRESS="$(run_capture_json "$GUARD_BIN" audit --egress --json)"

STATIC_NOTES_JOINED="$(printf '%s\n' "${STATIC_NOTES[@]+"${STATIC_NOTES[@]}"}")"

python3 - "$AS_JSON" "$IS_MACOS" "$STATIC_OK" "$STATIC_NOTES_JOINED" \
  "$STEP1_VERSION" "$STEP1_MACHO" "$STEP1_UPDATE" "$STEP1_ENROLL" \
  "$STEP3_RUST" "$STEP3_HOST" "$STEP3_LAUNCHER" "$STEP3_WEB" \
  "$STEP4_EGRESS" <<'PY'
import json
import sys

as_json = sys.argv[1] == "1"
is_macos = sys.argv[2] == "1"
static_ok = sys.argv[3] == "true"
static_notes = [line for line in sys.argv[4].splitlines() if line.strip()]

def parse_json(raw: str, label: str, notes: list[str]) -> dict:
    try:
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            notes.append(f"{label} returned non-object JSON")
            return {"verdict": "FAILED", "error": "non-object JSON"}
        return parsed
    except Exception as exc:
        notes.append(f"{label} returned invalid JSON: {exc}")
        return {"verdict": "FAILED", "error": f"invalid JSON: {exc}"}

step1_notes: list[str] = []
s1_ver = parse_json(sys.argv[5], "step1.version", step1_notes)
s1_macho = parse_json(sys.argv[6], "step1.macos_macho", step1_notes)
s1_update = parse_json(sys.argv[7], "step1.update_policy", step1_notes)
s1_enroll = parse_json(sys.argv[8], "step1.self_built_enrollment", step1_notes)

if (
    not s1_ver.get("guard_version")
    or s1_ver.get("license") != "PolyForm-Shield-1.0.0"
    or s1_ver.get("repo") != "https://github.com/steery-dev/guard"
    or s1_ver.get("protocol_version") != 1
):
    step1_notes.append("step1.version metadata invalid or incomplete")
if s1_update.get("verdict") != "VERIFIED":
    step1_notes.append(f"step1.update_policy verdict={s1_update.get('verdict')}")
if s1_enroll.get("verdict") != "VERIFIED":
    step1_notes.append(f"step1.self_built_enrollment verdict={s1_enroll.get('verdict')}")
if is_macos:
    if s1_macho.get("verdict") != "VERIFIED":
        step1_notes.append(f"step1.macos_macho verdict={s1_macho.get('verdict')}")
else:
    if s1_macho.get("verdict") not in ("VERIFIED", "SKIPPED_NON_MACOS"):
        step1_notes.append(f"step1.macos_macho verdict={s1_macho.get('verdict')}")

step1_ok = len(step1_notes) == 0

step3_notes: list[str] = []
s3_rust = parse_json(sys.argv[9], "step3.rust_guard_audit", step3_notes)
s3_host = parse_json(sys.argv[10], "step3.mac_guard_host", step3_notes)
s3_launcher = parse_json(sys.argv[11], "step3.mac_seatbelt_launcher", step3_notes)
s3_web = parse_json(sys.argv[12], "step3.mac_lockdown_webhost", step3_notes)

required_rust_bools = (
    "external_kernel_confinement",
    "peer_identity_verified",
    "partial_sandbox_impersonation_rejected",
    "home_subpath_bypass_rejected",
    "non_hardened_runtime_peer_rejected",
    "app_bundle_peer_verified",
    "unpinned_confined_peer_rejected",
    "ping_roundtrip_ok",
    "scm_rights_readonly_fd_ok",
    "scm_rights_write_denied",
    "unauthorized_op_denied",
    "open_url_spoofed_source_denied",
    "camelcase_secret_scrub_verified",
    "linux_bpf_vm_verified",
    "linux_landlock_abi_verified",
    "ffi_bridge_verified",
)
if s3_rust.get("verdict") != "VERIFIED":
    step3_notes.append(f"step3.rust_guard_audit verdict={s3_rust.get('verdict')}")
for key in required_rust_bools:
    if s3_rust.get(key) is not True:
        step3_notes.append(f"step3.rust_guard_audit.{key}={s3_rust.get(key)}")

for name, payload in (
    ("step3.mac_guard_host", s3_host),
    ("step3.mac_seatbelt_launcher", s3_launcher),
    ("step3.mac_lockdown_webhost", s3_web),
):
    v = payload.get("verdict")
    if is_macos:
        if v != "VERIFIED":
            step3_notes.append(f"{name} verdict={v}")
    else:
        if v not in ("VERIFIED", "SKIPPED_NON_MACOS"):
            step3_notes.append(f"{name} verdict={v}")

if is_macos:
    for key in (
        "closedBoxSteeryURLRequiresConsent",
        "spoofedSourceOpenURLBlockedOK",
        "scmRightsDrainAndErrorCleanupOK",
        "unboundStopPreservesForeignPathOK",
        "cardAnswerBypassBlockedAndSignedSealedOK",
        "cardAnswerVerifiedCardAndTouchIDOK",
        "singleFlightInteractiveSheetOK",
        "watchdogDetectsSelfPIDOverlayOK",
    ):
        if s3_host.get(key) is not True:
            step3_notes.append(f"step3.mac_guard_host.{key}={s3_host.get(key)}")
    for key in ("highFDClosed", "peerIdentityVerified", "unpinnedPeerRejected"):
        if s3_launcher.get(key) is not True:
            step3_notes.append(f"step3.mac_seatbelt_launcher.{key}={s3_launcher.get(key)}")
    for key in ("blackholeNilPortRejected", "unboundStopPreservesForeignPathOK"):
        if s3_web.get(key) is not True:
            step3_notes.append(f"step3.mac_lockdown_webhost.{key}={s3_web.get(key)}")

step3_ok = len(step3_notes) == 0

step4_notes: list[str] = []
s4_egress = parse_json(sys.argv[13], "step4.byok_zero_knowledge", step4_notes)
s4_egress["live_egress_command"] = "steery-guard audit --egress --json"
required_egress_bools = (
    "binary_pin_tamper_rejected",
    "harness_env_isolated",
    "cleartext_non_loopback_http_rejected",
    "curl_config_backslash_escaped",
    "http_response_stream_cap_enforced",
    "per_op_plain_fields_tightened",
    "sealed_field_keys_and_count_enforced",
    "card_answer_payload_sig_and_files_capped",
)
if (
    s4_egress.get("verdict") != "VERIFIED"
    or s4_egress.get("canary_plaintext_hits_on_wire") != 0
    or s4_egress.get("secret_token_hits_on_wire") != 0
    or s4_egress.get("hosted_judge_wire_bytes") != 0
):
    step4_notes.append(f"step4.byok_zero_knowledge verdict={s4_egress.get('verdict')}")
for key in required_egress_bools:
    if s4_egress.get(key) is not True:
        step4_notes.append(f"step4.byok_zero_knowledge.{key}={s4_egress.get(key)}")
step4_ok = len(step4_notes) == 0

step1_status = "VERIFIED" if step1_ok else "FAILED"
step2_status = "VERIFIED" if static_ok else "FAILED"
step3_status = "VERIFIED" if step3_ok else "FAILED"
step4_status = "VERIFIED" if step4_ok else "FAILED"
overall = "VERIFIED" if (step1_ok and static_ok and step3_ok and step4_ok) else "FAILED"

if as_json:
    out = {
        "verdict": overall,
        "step1_status": step1_status,
        "step1_notes": step1_notes,
        "step1_provenance": {
            "version": s1_ver,
            "macos_macho": s1_macho,
            "update_policy": s1_update,
            "self_built_enrollment": s1_enroll,
        },
        "step2_status": step2_status,
        "step2_static_audit_ok": static_ok,
        "step2_static_notes": static_notes,
        "step3_status": step3_status,
        "step3_notes": step3_notes,
        "step3_live_confinement": {
            "rust_guard_audit": s3_rust,
            "mac_guard_host": s3_host,
            "mac_seatbelt_launcher": s3_launcher,
            "mac_lockdown_webhost": s3_web,
        },
        "step4_status": step4_status,
        "step4_notes": step4_notes,
        "step4_byok_zero_knowledge": s4_egress,
    }
    print(json.dumps(out, indent=2))
else:
    print(f"Steery Public Guard 4-Step Audit: {overall}")
    print(f"  Step 1 (Provenance / Signing / Update / Self-Built): {step1_status}")
    print(f"  Step 2 (Static Public Guard Surface Audit):          {step2_status}")
    print(f"  Step 3 (Live OS-Kernel Confinement + WebKit):        {step3_status}")
    print(f"  Step 4 (Live Strict/BYOK Zero-Knowledge Egress):     {step4_status}")
    for label, notes in (
        ("Step 1 notes", step1_notes),
        ("Static audit notes", static_notes),
        ("Step 3 notes", step3_notes),
        ("Step 4 notes", step4_notes),
    ):
        if notes:
            print(f"  {label}:")
            for note in notes:
                print(f"    - {note}")

sys.exit(0 if overall == "VERIFIED" else 1)
PY
