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

if [ -n "$EXPECTED_TEAM" ]; then
  if ! [[ "$EXPECTED_TEAM" =~ ^[A-Z0-9]{10}$ ]]; then
    echo "FAIL: --expected-team-id must match ^[A-Z0-9]{10}$ (got '$EXPECTED_TEAM')" >&2
    exit 1
  fi
fi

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
    UI_ENT="$(/usr/bin/codesign -d --entitlements :- -- "$UI_APP" 2>/dev/null || true)"
    if [ "$UI_ID" != "dev.steery.ui.locked" ]; then
      echo "FAIL: SteeryUI bundle id is '$UI_ID', expected 'dev.steery.ui.locked'" >&2
      exit 1
    fi
    if grep -qE "keychain-access-groups|application-groups|audio-input|apple-events" <<<"$UI_ENT"; then
      echo "FAIL: SteeryUI carries forbidden TCC/Keychain/AppGroup entitlement" >&2
      exit 1
    fi
    if [ -n "$EXPECTED_TEAM" ]; then
      UI_REQ="anchor apple generic and certificate leaf[subject.OU] = \"$EXPECTED_TEAM\""
      if ! /usr/bin/codesign --verify --deep --strict "-R=$UI_REQ" -- "$UI_APP" 2>/dev/null; then
        echo "FAIL: SteeryUI failed Apple root + TeamIdentifier ($EXPECTED_TEAM) verification" >&2
        exit 1
      fi
    fi
    LOCKED_UI_CHECK="verified_distinct_zero_tcc"
  fi
fi

# Verify codesign integrity and Apple Developer Team ID via Security.framework designated requirements
# (never trusting raw stderr TeamIdentifier= lines, which ad-hoc Identifier/path newlines can spoof).
CODESIGN_INFO="$(/usr/bin/codesign -dvv -- "$TARGET" 2>&1 || true)"
SIGN_ID="$(printf '%s\n' "$CODESIGN_INFO" | awk -F= '/^Identifier=/{print $2; exit}')"
CODESIGN_STRICT="skipped"
VERIFIED_TEAM=""

if [ -n "$EXPECTED_TEAM" ]; then
  TEAM_REQ="anchor apple generic and certificate leaf[subject.OU] = \"$EXPECTED_TEAM\""
  if /usr/bin/codesign --verify --deep --strict "-R=$TEAM_REQ" -- "$TARGET" 2>/dev/null; then
    CODESIGN_STRICT="valid"
    VERIFIED_TEAM="$EXPECTED_TEAM"
  else
    echo "FAIL: codesign Apple root + TeamIdentifier ($EXPECTED_TEAM) verification failed on $TARGET" >&2
    exit 1
  fi
elif /usr/bin/codesign -dv -- "$TARGET" >/dev/null 2>&1; then
  if /usr/bin/codesign --verify --deep --strict -- "$TARGET" 2>/dev/null; then
    CODESIGN_STRICT="valid"
  else
    echo "FAIL: codesign --verify --deep --strict failed on $TARGET" >&2
    exit 1
  fi
  while IFS= read -r cand_team; do
    if [[ "$cand_team" =~ ^[A-Z0-9]{10}$ ]]; then
      CAND_REQ="anchor apple generic and certificate leaf[subject.OU] = \"$cand_team\""
      if /usr/bin/codesign --verify --deep --strict "-R=$CAND_REQ" -- "$TARGET" 2>/dev/null; then
        VERIFIED_TEAM="$cand_team"
        break
      fi
    fi
  done < <(printf '%s\n' "$CODESIGN_INFO" | awk -F= '/^TeamIdentifier=/{print $2}')
  if [ -z "$VERIFIED_TEAM" ]; then
    VERIFIED_TEAM="adhoc"
  fi
else
  VERIFIED_TEAM="unsigned"
fi

# Strip LC_CODE_SIGNATURE on a temporary copy and hash the deterministic unsigned Mach-O payload.
TMP_BIN="$WORK/unsigned-macho"
cp "$MAIN_BIN" "$TMP_BIN"
/usr/bin/codesign --remove-signature -- "$TMP_BIN" 2>/dev/null || true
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
  python3 - "$TARGET" "$IS_APP_BUNDLE" "$CODESIGN_STRICT" "${SIGN_ID:-none}" "${VERIFIED_TEAM:-adhoc}" \
    "$LOCKED_UI_CHECK" "$UNSIGNED_SHA" "$SHA_MATCH" "$COSIGN_STATUS" <<'PY'
import json
import sys

out = {
    "target": sys.argv[1],
    "is_app_bundle": sys.argv[2] == "1",
    "codesign_strict": sys.argv[3],
    "identifier": sys.argv[4],
    "team_id": sys.argv[5],
    "locked_ui_check": sys.argv[6],
    "unsigned_macho_sha256": sys.argv[7],
    "sha256_match": sys.argv[8],
    "cosign_rekor": sys.argv[9],
    "verdict": "VERIFIED",
}
print(json.dumps(out, indent=2))
PY
else
  echo "VERIFIED target=$TARGET id=${SIGN_ID:-none} team=${VERIFIED_TEAM:-adhoc} unsigned_macho_sha256=$UNSIGNED_SHA"
fi
