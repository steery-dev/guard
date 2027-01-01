#!/usr/bin/env bash
# Builds and installs a customer self-built Public Guard (`SteeryGuard.app` + `steery-guard`)
# from verifiable PolyForm Shield 1.0.0 source (`github.com/steery-dev/guard`).
#
# Signing modes (solving macOS ad-hoc exit 137 on keychain-access-groups):
#   --identity "<cert>"  Signs with your stable local Apple Dev / Corporate Dev ID certificate
#                        (retains Secure Enclave + keychain-access-groups).
#   --ad-hoc             Signs ad-hoc WITHOUT keychain-access-groups / application-groups so
#                        macOS never SIGKILLs (exit 137) the binary; uses the app's own Keychain.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SIGN_MODE="ad-hoc"
SIGN_IDENTITY="-"
PROFILE="release"
INSTALL_DIR="$HOME/Applications/SteeryGuardSelfBuilt"
DRY_RUN=0

while [ $# -gt 0 ]; do
  case "$1" in
    --identity) SIGN_MODE="identity"; SIGN_IDENTITY="$2"; shift 2 ;;
    --ad-hoc) SIGN_MODE="ad-hoc"; SIGN_IDENTITY="-"; shift ;;
    --profile) PROFILE="$2"; shift 2 ;;
    --install-dir) INSTALL_DIR="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help)
      echo "Usage: $0 [--identity \"Apple Development: ...\" | --ad-hoc] [--profile debug|release] [--install-dir <dir>] [--dry-run]"
      exit 0
      ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
done

BUILD_OUT="$ROOT/target/self-built-guard-$PROFILE"
"$ROOT/scripts/build-guard-repro.sh" --profile "$PROFILE" --with-mac --out "$BUILD_OUT"

if [ "$DRY_RUN" = "1" ]; then
  echo "DRY_RUN_OK built binaries at $BUILD_OUT (signing_mode=$SIGN_MODE)"
  exit 0
fi

mkdir -p "$INSTALL_DIR/bin"
cp "$BUILD_OUT/steery-guard" "$INSTALL_DIR/bin/steery-guard"
chmod 755 "$INSTALL_DIR/bin/steery-guard"

if [ "$(uname -s)" = "Darwin" ]; then
  APP="$INSTALL_DIR/SteeryGuard.app"
  WEB_APP="$APP/Contents/Helpers/SteeryWebHost.app"
  rm -rf "$APP"
  mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$WEB_APP/Contents/MacOS"

  cp "$BUILD_OUT/steery-guard-host" "$APP/Contents/MacOS/SteeryGuard"
  cp "$BUILD_OUT/steery-launcher" "$APP/Contents/MacOS/SteeryLauncher"
  cp "$BUILD_OUT/steery-guard" "$APP/Contents/MacOS/steery-guard"
  cp "$BUILD_OUT/steery-web-host" "$WEB_APP/Contents/MacOS/SteeryWebHost"

  if [ -f "$ROOT/crates/steery-guard-sandbox/profiles/macos/gui-windowserver.sb" ]; then
    cp "$ROOT/crates/steery-guard-sandbox/profiles/macos/gui-windowserver.sb" "$APP/Contents/Resources/"
    cp "$ROOT/crates/steery-guard-sandbox/profiles/macos/strict-headless.sb" "$APP/Contents/Resources/"
  elif [ -f "$ROOT/profiles/macos/gui-windowserver.sb" ]; then
    cp "$ROOT/profiles/macos/gui-windowserver.sb" "$APP/Contents/Resources/"
    cp "$ROOT/profiles/macos/strict-headless.sb" "$APP/Contents/Resources/"
  fi

  cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>SteeryGuard</string>
  <key>CFBundleIdentifier</key><string>dev.steery.guard.selfbuilt</string>
  <key>CFBundleName</key><string>SteeryGuard</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>1.0.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>LSMinimumSystemVersion</key><string>15.0</string>
  <key>LSUIElement</key><true/>
</dict>
</plist>
PLIST

  cat > "$WEB_APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>SteeryWebHost</string>
  <key>CFBundleIdentifier</key><string>dev.steery.webhost.selfbuilt</string>
  <key>CFBundleName</key><string>SteeryWebHost</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>1.0.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>LSMinimumSystemVersion</key><string>15.0</string>
  <key>LSUIElement</key><true/>
</dict>
</plist>
PLIST

  WORK="$(mktemp -d)"
  trap 'rm -rf "$WORK"' EXIT

  cat > "$WORK/webhost.entitlements" <<'ENT'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.security.app-sandbox</key><true/>
  <key>com.apple.security.network.client</key><true/>
</dict>
</plist>
ENT

  if [ "$SIGN_MODE" = "ad-hoc" ]; then
    # Ad-hoc profile intentionally omits keychain-access-groups & application-groups
    # so macOS AMFI never terminates the process with SIGKILL (exit 137).
    cat > "$WORK/guard.entitlements" <<'ENT'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.security.app-sandbox</key><false/>
</dict>
</plist>
ENT
  else
    cat > "$WORK/guard.entitlements" <<'ENT'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.security.app-sandbox</key><false/>
  <key>com.apple.security.automation.apple-events</key><true/>
  <key>com.apple.security.device.audio-input</key><true/>
</dict>
</plist>
ENT
  fi

  codesign --force --sign "$SIGN_IDENTITY" --options runtime "$INSTALL_DIR/bin/steery-guard"
  codesign --force --sign "$SIGN_IDENTITY" --options runtime "$APP/Contents/MacOS/SteeryLauncher"
  codesign --force --sign "$SIGN_IDENTITY" --options runtime "$APP/Contents/MacOS/steery-guard"
  codesign --force --sign "$SIGN_IDENTITY" --options runtime --entitlements "$WORK/webhost.entitlements" "$WEB_APP"
  codesign --force --sign "$SIGN_IDENTITY" --options runtime --entitlements "$WORK/guard.entitlements" "$APP"
  codesign --verify --deep --strict "$APP"

  "$ROOT/scripts/verify-macos-macho.sh" "$APP"
fi

cat <<EOF

Self-built Public Guard installed cleanly at: $INSTALL_DIR
Next step — enroll this self-built Guard with 1 live Member signed Go (no Apple Team ID App Attest needed):
  $INSTALL_DIR/bin/steery-guard enroll-self-built \\
    --chain <workspace-trust-chain.json> \\
    --approver-key-id <existing-member-key-id> \\
    --approver-priv-b64 <approver-p256-scalar-b64url> \\
    --member-id <member-uuid> \\
    --device-key-id self-built-guard-\$(hostname -s) \\
    --out <updated-trust-chain.json> \\
    --json
EOF
