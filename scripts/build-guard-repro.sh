#!/usr/bin/env bash
# Reproducible build runner for Steery Public Guard (PolyForm Shield 1.0.0).
# Exports RUSTC_WRAPPER="" (no Kache), CARGO_INCREMENTAL=0, ZERO_AR_DATE=1,
# SOURCE_DATE_EPOCH, --remap-path-prefix, -C codegen-units=1, and --locked.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROFILE="release"
OUT_DIR=""
WITH_MAC=0
VERIFY_DETERMINISM=0

while [ $# -gt 0 ]; do
  case "$1" in
    --profile) PROFILE="$2"; shift 2 ;;
    --out) OUT_DIR="$2"; shift 2 ;;
    --with-mac) WITH_MAC=1; shift ;;
    --verify-determinism) VERIFY_DETERMINISM=1; shift ;;
    -h|--help)
      echo "Usage: $0 [--profile debug|release] [--out <dir>] [--with-mac] [--verify-determinism]"
      exit 0
      ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
done

OUT_DIR="${OUT_DIR:-$ROOT/target/guard-repro-$PROFILE}"
export RUSTC_WRAPPER=""
export CARGO_INCREMENTAL=0
export ZERO_AR_DATE=1
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1766620800}"
export LC_ALL=C
export TZ=UTC

SWIFT_PKG=""
if [ -f "$ROOT/apps/apple/SteeryGuardBridge/Package.swift" ]; then
  SWIFT_PKG="$ROOT/apps/apple/SteeryGuardBridge"
elif [ -f "$ROOT/apple/Package.swift" ]; then
  SWIFT_PKG="$ROOT/apple"
fi

build_once() {
  local target_dir="$1"
  local dest_dir="$2"
  mkdir -p "$dest_dir"

  local cargo_profile_flag=()
  local profile_subdir="debug"
  if [ "$PROFILE" = "release" ]; then
    cargo_profile_flag=(--release)
    profile_subdir="release"
  fi

  local cargo_home_remap=""
  if [ -n "${CARGO_HOME:-}" ]; then
    cargo_home_remap="--remap-path-prefix=${CARGO_HOME}=/cargo-home"
  elif [ -d "$HOME/.cargo" ]; then
    cargo_home_remap="--remap-path-prefix=${HOME}/.cargo=/cargo-home"
  fi

  local rflags="--remap-path-prefix=${ROOT}=/steery-guard --remap-path-prefix=${target_dir}=/target ${cargo_home_remap} -C codegen-units=1 -C debuginfo=0"
  if [ "$(uname -s)" = "Darwin" ]; then
    rflags="${rflags} -C link-arg=-Wl,-reproducible"
  fi

  if [ ! -f "$ROOT/Cargo.lock" ]; then
    echo "FAIL: $ROOT/Cargo.lock is missing; reproducible builds require a committed Cargo.lock (--locked)" >&2
    exit 1
  fi
  local lock_flag=(--locked)

  (
    cd "$ROOT"
    RUSTFLAGS="$rflags" CARGO_TARGET_DIR="$target_dir" \
      cargo build ${lock_flag[@]+"${lock_flag[@]}"} ${cargo_profile_flag[@]+"${cargo_profile_flag[@]}"} \
      -p steery-guard-core -p steery-guard-bin
  )

  cp "$target_dir/$profile_subdir/steery-guard" "$dest_dir/steery-guard"
  if [ "$(uname -s)" = "Darwin" ]; then
    # Sign self-built Guard with Hardened Runtime (CS_RUNTIME|CS_ENFORCEMENT|CS_KILL) so
    # DYLD_INSERT_LIBRARIES is blocked by the kernel; hash_file strips LC_CODE_SIGNATURE for determinism.
    codesign --force --sign - --options runtime "$dest_dir/steery-guard" >/dev/null 2>&1
  fi
  cp "$target_dir/$profile_subdir/libsteery_guard_core.a" "$dest_dir/libsteery_guard_core.a"

  if [ "$WITH_MAC" = "1" ] && [ "$(uname -s)" = "Darwin" ] && [ -n "$SWIFT_PKG" ]; then
    local swift_cfg="$PROFILE"
    local scratch="$target_dir/swift-build"
    local scratch_real
    mkdir -p "$scratch"
    scratch_real="$(cd "$scratch" && pwd -P)"
    swift build \
      --package-path "$SWIFT_PKG" \
      --scratch-path "$scratch" \
      -c "$swift_cfg" \
      -Xswiftc -gnone \
      -Xswiftc -file-prefix-map -Xswiftc "${ROOT}=/steery-guard" \
      -Xswiftc -file-prefix-map -Xswiftc "${target_dir}=/target" \
      -Xcc "-ffile-prefix-map=${ROOT}=/steery-guard" \
      -Xcc "-ffile-prefix-map=${target_dir}=/target" \
      -Xlinker "$dest_dir/libsteery_guard_core.a" \
      -Xlinker -reproducible \
      -Xlinker -S \
      -Xlinker -no_uuid
    local bin_dir
    bin_dir="$(swift build --package-path "$SWIFT_PKG" --scratch-path "$scratch" -c "$swift_cfg" --show-bin-path)"
    for b in steery-guard-host steery-web-host steery-launcher; do
      cp "$bin_dir/$b" "$dest_dir/$b"
      # Remove SwiftPM's build-directory LC_RPATH and re-apply ad-hoc signature for bit-identical Mach-O payloads.
      while IFS= read -r rp; do
        case "$rp" in
          "$scratch"*|"$scratch_real"*|"/private$scratch"*)
            install_name_tool -delete_rpath "$rp" "$dest_dir/$b" 2>/dev/null || true
            ;;
        esac
      done < <(otool -l "$dest_dir/$b" | awk '/cmd LC_RPATH/{f=1} f && /path /{print $2; f=0}')
      codesign --force --sign - --options runtime "$dest_dir/$b" >/dev/null 2>&1
    done
  fi
}

hash_file() {
  local f="$1"
  if [ "$(uname -s)" = "Darwin" ]; then
    local tmp
    tmp="$(mktemp)"
    cp "$f" "$tmp"
    # Strip ad-hoc or linker-applied LC_CODE_SIGNATURE on macOS Mach-O binaries before hashing.
    if file "$tmp" | grep "Mach-O" >/dev/null; then
      codesign --remove-signature "$tmp" 2>/dev/null || true
    fi
    local h
    h="$(shasum -a 256 "$tmp" | awk '{print $1}')"
    rm -f "$tmp"
    echo "$h"
  else
    sha256sum "$f" | awk '{print $1}'
  fi
}

if [ "$VERIFY_DETERMINISM" = "1" ]; then
  TMP_WORK="$(mktemp -d)"
  trap 'rm -rf "$TMP_WORK"' EXIT
  build_once "$TMP_WORK/t1" "$TMP_WORK/out1"
  build_once "$TMP_WORK/t2" "$TMP_WORK/out2"
  mkdir -p "$OUT_DIR"
  cp -R "$TMP_WORK/out1/." "$OUT_DIR/"

  EXPECTED_OUTPUTS=(steery-guard libsteery_guard_core.a)
  if [ "$WITH_MAC" = "1" ] && [ "$(uname -s)" = "Darwin" ] && [ -n "$SWIFT_PKG" ]; then
    EXPECTED_OUTPUTS+=(steery-guard-host steery-web-host steery-launcher)
  fi

  PRIMARY_HASH=""
  for item in "${EXPECTED_OUTPUTS[@]}"; do
    if [ ! -f "$TMP_WORK/out1/$item" ] || [ ! -f "$TMP_WORK/out2/$item" ]; then
      echo "DETERMINISM FAILURE: missing expected output '$item' in build1 or build2" >&2
      exit 1
    fi
    h1="$(hash_file "$TMP_WORK/out1/$item")"
    h2="$(hash_file "$TMP_WORK/out2/$item")"
    if [ "$h1" != "$h2" ]; then
      echo "DETERMINISM FAILURE for $item: build1=$h1 != build2=$h2" >&2
      exit 1
    fi
    if [ "$item" = "steery-guard" ]; then
      PRIMARY_HASH="$h1"
    fi
  done
  echo "REPRODUCIBLE_BUILD_VERIFIED count=${#EXPECTED_OUTPUTS[@]} sha256=$PRIMARY_HASH"
else
  build_once "$ROOT/target/guard-repro-work" "$OUT_DIR"
fi

# Emit SHA256SUMS.txt and provenance metadata.
(
  cd "$OUT_DIR"
  : > SHA256SUMS.txt
  for item in steery-guard libsteery_guard_core.a steery-guard-host steery-web-host steery-launcher; do
    if [ -f "$item" ]; then
      printf "%s  %s\n" "$(hash_file "$item")" "$item" >> SHA256SUMS.txt
    fi
  done
)

GIT_SHA="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
RUSTC_VER="$(rustc --version)"
cat > "$OUT_DIR/build-provenance.json" <<JSON
{
  "license": "PolyForm-Shield-1.0.0",
  "repo": "https://github.com/steery-dev/guard",
  "git_commit": "$GIT_SHA",
  "profile": "$PROFILE",
  "source_date_epoch": "$SOURCE_DATE_EPOCH",
  "rustc_version": "$RUSTC_VER",
  "rustc_wrapper": "",
  "os": "$(uname -s)",
  "arch": "$(uname -m)"
}
JSON

cat "$OUT_DIR/SHA256SUMS.txt"
