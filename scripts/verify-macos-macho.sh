#!/usr/bin/env bash
# Verifies a macOS Steery.app bundle or standalone Guard Mach-O binary:
# 1. Checks codesign integrity, TeamIdentifier, and locked-UI bundle isolation (`dev.steery.ui.locked`, 0 TCC).
# 2. Strips LC_CODE_SIGNATURE on a temporary copy (never mutating the installed app) and hashes unsigned Mach-O.
# 3. Optionally matches expected SHA-256 and verifies Cosign/Rekor bundle if supplied.
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "Usage: $0 <path-to-Steery.app-or-Mach-O> [--expected-sha256 <hex>] [--expected-team-id <TEAMID>] [--cosign-bundle <bundle.json>] [--json]" >&2
  exit 2
fi

TARGET="$1"
shift
EXPECTED_SHA=""
EXPECTED_TEAM=""
COSIGN_BUNDLE=""
AS_JSON=0

while [ $# -gt 0 ]; do
  case "$1" in
    --expected-sha256) EXPECTED_SHA="$2"; shift 2 ;;
    --expected-team-id) EXPECTED_TEAM="$2"; shift 2 ;;
    --cosign-bundle) COSIGN_BUNDLE="$2"; shift 2 ;;
    --json) AS_JSON=1; shift ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
done

if [ ! -e "$TARGET" ]; then
  echo "Target not found: $TARGET" >&2
  exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

IS_APP_BUNDLE=0
MAIN_BIN="$TARGET"
LOCKED_UI_CHECK="not_applicable"

if [ -d "$TARGET" ] && [[ "$TARGET" == *.app ]]; then
  IS_APP_BUNDLE=1
  EXEC_NAME="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$TARGET/Contents/Info.plist" 2>/dev/null || basename "$TARGET" .app)"
  MAIN_BIN="$TARGET/Contents/MacOS/$EXEC_NAME"
  if [ ! -f "$MAIN_BIN" ]; then
    echo "App executable missing: $MAIN_BIN" >&2
    exit 1
  fi

  UI_APP="$TARGET/Contents/Helpers/SteeryUI.app"
  if [ -d "$UI_APP" ]; then
    UI_ID="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$UI_APP/Contents/Info.plist" 2>/dev/null || echo "")"
    UI_ENT="$(codesign -d --entitlements :- "$UI_APP" 2>/dev/null || true)"
    if [ "$UI_ID" != "dev.steery.ui.locked" ]; then
      echo "FAIL: SteeryUI bundle id is '$UI_ID', expected 'dev.steery.ui.locked'" >&2
      exit 1
    fi
    if echo "$UI_ENT" | grep -qE "keychain-access-groups|application-groups|audio-input|apple-events"; then
      echo "FAIL: SteeryUI carries forbidden TCC/Keychain/AppGroup entitlement" >&2
      exit 1
    fi
    LOCKED_UI_CHECK="verified_distinct_zero_tcc"
  fi
fi

# Verify codesign metadata (ad-hoc or Developer ID).
CODESIGN_INFO="$(codesign -dvv "$TARGET" 2>&1 || true)"
TEAM_ID="$(echo "$CODESIGN_INFO" | awk -F= '/^TeamIdentifier=/{print $2; exit}')"
SIGN_ID="$(echo "$CODESIGN_INFO" | awk -F= '/^Identifier=/{print $2; exit}')"
CODESIGN_STRICT="skipped"
if echo "$CODESIGN_INFO" | grep -q "Signature="; then
  if codesign --verify --deep --strict "$TARGET" 2>/dev/null; then
    CODESIGN_STRICT="valid"
  else
    CODESIGN_STRICT="invalid"
    echo "FAIL: codesign --verify --deep --strict failed on $TARGET" >&2
    exit 1
  fi
fi

if [ -n "$EXPECTED_TEAM" ] && [ "$TEAM_ID" != "$EXPECTED_TEAM" ]; then
  echo "FAIL: TeamIdentifier='$TEAM_ID' != expected '$EXPECTED_TEAM'" >&2
  exit 1
fi

# Strip LC_CODE_SIGNATURE on a temporary copy and hash the deterministic unsigned Mach-O payload.
TMP_BIN="$WORK/unsigned-macho"
cp "$MAIN_BIN" "$TMP_BIN"
codesign --remove-signature "$TMP_BIN" 2>/dev/null || true
UNSIGNED_SHA="$(shasum -a 256 "$TMP_BIN" | awk '{print $1}')"

SHA_MATCH="not_checked"
if [ -n "$EXPECTED_SHA" ]; then
  if [ "$UNSIGNED_SHA" != "$EXPECTED_SHA" ]; then
    echo "FAIL: unsigned Mach-O SHA-256 '$UNSIGNED_SHA' != expected '$EXPECTED_SHA'" >&2
    exit 1
  fi
  SHA_MATCH="matched"
fi

COSIGN_STATUS="not_checked"
if [ -n "$COSIGN_BUNDLE" ]; then
  if ! command -v cosign >/dev/null 2>&1; then
    echo "FAIL: --cosign-bundle supplied but cosign CLI is not installed" >&2
    exit 1
  fi
  cosign verify-blob --bundle "$COSIGN_BUNDLE" "$TMP_BIN" >/dev/null
  COSIGN_STATUS="verified"
fi

if [ "$AS_JSON" = "1" ]; then
  cat <<JSON
{
  "target": "$TARGET",
  "is_app_bundle": $( [ "$IS_APP_BUNDLE" = "1" ] && echo true || echo false ),
  "codesign_strict": "$CODESIGN_STRICT",
  "identifier": "${SIGN_ID:-none}",
  "team_id": "${TEAM_ID:-adhoc}",
  "locked_ui_check": "$LOCKED_UI_CHECK",
  "unsigned_macho_sha256": "$UNSIGNED_SHA",
  "sha256_match": "$SHA_MATCH",
  "cosign_rekor": "$COSIGN_STATUS",
  "verdict": "VERIFIED"
}
JSON
else
  echo "VERIFIED target=$TARGET id=${SIGN_ID:-none} team=${TEAM_ID:-adhoc} unsigned_macho_sha256=$UNSIGNED_SHA"
fi
