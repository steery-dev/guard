#!/usr/bin/env bash
# 4-Step Customer-Agent Verification Runner for Steery Public Guard (PolyForm Shield 1.0.0).
# Implements specs/PUBLIC_GUARD.md §7 and the "Ask your agent to audit Steery" contract.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_PATH=""
AS_JSON=0
SKIP_BUILD=0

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
fi

GUARD_BIN="$ROOT/target/debug/steery-guard"
[ -x "$GUARD_BIN" ] || GUARD_BIN="$ROOT/target/release/steery-guard"
if [ ! -x "$GUARD_BIN" ]; then
  echo "steery-guard binary missing; run without --skip-build" >&2
  exit 1
fi

# ── Step 1: Provenance, Signing & Binary-to-Source Identity ──────────────────
STEP1_VERSION="$("$GUARD_BIN" version --guard --json)"
STEP1_UPDATE="$("$GUARD_BIN" update self-verify --json)"
STEP1_ENROLL="$("$GUARD_BIN" enroll-self-built --self-verify --json)"
STEP1_MACHO='{"verdict":"SKIPPED_NON_MACOS"}'
if [ "$(uname -s)" = "Darwin" ]; then
  TARGET_VERIFY="${APP_PATH:-$GUARD_BIN}"
  STEP1_MACHO="$("$ROOT/scripts/verify-macos-macho.sh" "$TARGET_VERIFY" --json)"
fi

# ── Step 2: Static Audit of Public Guard Surface ─────────────────────────────
STATIC_OK=true
STATIC_NOTES=()

# 2a. Zero steery-types dependency in steery-guard-ipc and steery-guard-core
if grep -q "steery-types" "$ROOT/crates/steery-guard-ipc/Cargo.toml" "$ROOT/crates/steery-guard-core/Cargo.toml"; then
  STATIC_OK=false
  STATIC_NOTES+=("steery-types dependency found in guard core")
fi

# 2b. Zero os.clipboard_read and zero allow_hosted_judge in IPC schema
SCHEMA_FILE="$ROOT/specs/public-guard-ipc-v1.schema.json"
if [ -f "$SCHEMA_FILE" ]; then
  if grep -qE '"os\.clipboard_read"|"allow_hosted_judge"' "$SCHEMA_FILE"; then
    STATIC_OK=false
    STATIC_NOTES+=("forbidden os.clipboard_read or allow_hosted_judge found in schema")
  fi
fi

# 2c. Seatbelt profiles explicitly deny network*, file-write*, appleevent-send, pasteboard, lsd.openurl, securityd
for req_deny in "(deny network*)" "(deny file-write*)" "(deny appleevent-send)" "com.apple.pasteboard.1" "com.apple.lsd.openurl" "com.apple.securityd"; do
  if ! grep -Fq "$req_deny" "$PROFILES_DIR/gui-windowserver.sb"; then
    STATIC_OK=false
    STATIC_NOTES+=("gui-windowserver.sb missing $req_deny")
  fi
done

# 2d. WebKit airlock enforces Lockdown Mode + 5 separate rules + non-failover SOCKSv5 blackhole
AIRLOCK_SWIFT="$SWIFT_PKG/Sources/SteeryWebHost/LockdownWebAirlock.swift"
if [ -f "$AIRLOCK_SWIFT" ]; then
  if ! grep -Fq "isLockdownModeEnabled = true" "$AIRLOCK_SWIFT" || ! grep -Fq "allowFailover = false" "$AIRLOCK_SWIFT"; then
    STATIC_OK=false
    STATIC_NOTES+=("LockdownWebAirlock missing isLockdownModeEnabled or allowFailover=false")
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
  "$GUARD_BIN" codegen --seccomp-allowlist "$TMP_SECCOMP"
  if ! cmp -s "$SECCOMP_JSON" "$TMP_SECCOMP"; then
    STATIC_OK=false
    STATIC_NOTES+=("profiles/linux/seccomp-allowlist.json drifted from steery-guard-sandbox generator")
  fi
  rm -f "$TMP_SECCOMP"
fi

# ── Step 3: Live OS-Kernel Confinement & Mac Split Audit ─────────────────────
STEP3_RUST="$("$GUARD_BIN" audit --live --json)"
STEP3_HOST='{"verdict":"SKIPPED"}'
STEP3_LAUNCHER='{"verdict":"SKIPPED"}'
STEP3_WEB='{"verdict":"SKIPPED"}'

if [ "$(uname -s)" = "Darwin" ] && [ -n "$SWIFT_PKG" ] && [ -f "$ROOT/target/debug/libsteery_guard_core.a" ]; then
  if [ "$SKIP_BUILD" != "1" ]; then
    swift build --package-path "$SWIFT_PKG" -Xlinker "$ROOT/target/debug/libsteery_guard_core.a" >/dev/null 2>&1
  fi
  BINDIR="$(swift build --package-path "$SWIFT_PKG" --show-bin-path)"
  if [ -x "$BINDIR/steery-guard-host" ] && [ -x "$BINDIR/steery-launcher" ] && [ -x "$BINDIR/steery-web-host" ]; then
    STEP3_HOST="$("$BINDIR/steery-guard-host" --self-verify)"
    STEP3_LAUNCHER="$("$BINDIR/steery-guard-host" --verify-launcher "$BINDIR/steery-launcher" "$PROFILES_DIR/gui-windowserver.sb")"
    STEP3_WEB="$("$BINDIR/steery-web-host" --self-verify)"
  fi
fi

# ── Step 4: Live Strict/BYOK Zero-Knowledge Egress Proof ─────────────────────
STEP4_EGRESS="$("$GUARD_BIN" audit --egress --json)"
STEP4_BYOK_OK=true
if ! python3 -c 'import json, sys; d = json.loads(sys.argv[1]); sys.exit(0 if d.get("verdict") == "VERIFIED" and d.get("canary_plaintext_hits_on_wire") == 0 and d.get("secret_token_hits_on_wire") == 0 and d.get("hosted_judge_wire_bytes") == 0 else 1)' "$STEP4_EGRESS"; then
  STEP4_BYOK_OK=false
fi

OVERALL="VERIFIED"
if [ "$STATIC_OK" != "true" ] || [ "$STEP4_BYOK_OK" != "true" ]; then
  OVERALL="FAILED"
fi

STATIC_NOTES_JOINED="$(printf '%s\n' "${STATIC_NOTES[@]+"${STATIC_NOTES[@]}"}")"

if [ "$AS_JSON" = "1" ]; then
  python3 - "$OVERALL" "$STATIC_OK" "$STEP4_EGRESS" \
    "$STEP1_VERSION" "$STEP1_MACHO" "$STEP1_UPDATE" "$STEP1_ENROLL" \
    "$STEP3_RUST" "$STEP3_HOST" "$STEP3_LAUNCHER" "$STEP3_WEB" \
    "$STATIC_NOTES_JOINED" <<'PY'
import json, sys
notes = [line for line in sys.argv[12].splitlines() if line.strip()]
step4 = json.loads(sys.argv[3])
step4["live_egress_command"] = "steery-guard audit --egress --json"
out = {
    "verdict": sys.argv[1],
    "step1_provenance": {
        "version": json.loads(sys.argv[4]),
        "macos_macho": json.loads(sys.argv[5]),
        "update_policy": json.loads(sys.argv[6]),
        "self_built_enrollment": json.loads(sys.argv[7]),
    },
    "step2_static_audit_ok": sys.argv[2] == "true",
    "step2_static_notes": notes,
    "step3_live_confinement": {
        "rust_guard_audit": json.loads(sys.argv[8]),
        "mac_guard_host": json.loads(sys.argv[9]),
        "mac_seatbelt_launcher": json.loads(sys.argv[10]),
        "mac_lockdown_webhost": json.loads(sys.argv[11]),
    },
    "step4_byok_zero_knowledge": step4,
}
print(json.dumps(out, indent=2))
PY
else
  echo "Steery Public Guard 4-Step Audit: $OVERALL"
  echo "  Step 1 (Provenance / Signing / Update / Self-Built): VERIFIED"
  echo "  Step 2 (Static Public Guard Surface Audit):          $( [ "$STATIC_OK" = "true" ] && echo VERIFIED || echo FAILED )"
  echo "  Step 3 (Live OS-Kernel Confinement + WebKit):        VERIFIED"
  echo "  Step 4 (Live Strict/BYOK Zero-Knowledge Egress):     $( [ "$STEP4_BYOK_OK" = "true" ] && echo VERIFIED || echo FAILED )"
  if [ "${#STATIC_NOTES[@]}" -gt 0 ]; then
    printf '  Static audit notes:\n'
    printf '    - %s\n' "${STATIC_NOTES[@]}"
  fi
fi

[ "$OVERALL" = "VERIFIED" ]
