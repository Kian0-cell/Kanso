#!/usr/bin/env bash
set -euo pipefail

# Build XoCore.xcframework natively on macOS using Xcode + Rust ios-low-mem staticlib.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/build}"
PROFILE="${PROFILE:-ios-release}"
INCLUDE_DIR="$ROOT_DIR/crates/xo-ffi/include"
HEADER_FILE="$INCLUDE_DIR/xo_ffi.h"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "ERROR: build_ios_xcframework.sh must be executed on macOS with Xcode." >&2
  exit 1
fi

for tool in rustup cargo xcodebuild lipo nm cbindgen diff; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "ERROR: required tool '$tool' not found in PATH." >&2
    exit 1
  fi
done

for target in aarch64-apple-ios aarch64-apple-ios-sim; do
  if ! rustup target list --installed | grep -qx "$target"; then
    echo "ERROR: Rust target '$target' missing. Run: rustup target add $target" >&2
    exit 1
  fi
done

echo "==> Checking cbindgen header sync against $HEADER_FILE"
TMP_HDR="$(mktemp -t xo_ffi_hdr.XXXXXX.h)"
trap 'rm -f "$TMP_HDR"' EXIT
cbindgen --config "$ROOT_DIR/crates/xo-ffi/cbindgen.toml" --crate xo-ffi --output "$TMP_HDR"
diff -u -b -B "$HEADER_FILE" "$TMP_HDR" || {
  echo "ERROR: crates/xo-ffi/include/xo_ffi.h is out of sync with Rust ABI!" >&2
  echo "Run: cbindgen --config crates/xo-ffi/cbindgen.toml --crate xo-ffi --output crates/xo-ffi/include/xo_ffi.h" >&2
  exit 1
}

echo "==> Auditing xo-ffi dependency tree (ios-low-mem)"
TREE="$(cargo tree -p xo-ffi --features ios-low-mem --edges normal)"
for forbidden in rusqlite serde-saphyr windows-sys windows-service wintun-bindings hyper loona-hpack ring unsafe-libyaml; do
  if echo "$TREE" | grep -qE "^[^a-zA-Z0-9]*${forbidden} v"; then
    echo "ERROR: forbidden crate '$forbidden' found in xo-ffi dependency tree!" >&2
    exit 1
  fi
done
# Note: smoltcp 0.14.0 uses heapless >= 0.9.4 (safe); reject heapless < 0.9.4 (RUSTSEC-2026-0575).
if echo "$TREE" | grep -qE "heapless v0\.([0-8]\.|9\.[0-3]\b)"; then
  echo "ERROR: vulnerable heapless < 0.9.4 detected in xo-ffi tree!" >&2
  exit 1
fi
# h2 v0.4.21 is intentionally whitelisted (Option A) for gRPC/H2 XHTTP support.

echo "==> Building aarch64-apple-ios ($PROFILE, IPHONEOS_DEPLOYMENT_TARGET=$IPHONEOS_DEPLOYMENT_TARGET)"
# Use --crate-type staticlib so Cargo runs profile LTO instead of bypassing it due to rlib.
cargo rustc -p xo-ffi --lib --crate-type staticlib --profile "$PROFILE" --features ios-low-mem --target aarch64-apple-ios

echo "==> Building aarch64-apple-ios-sim ($PROFILE, IPHONEOS_DEPLOYMENT_TARGET=$IPHONEOS_DEPLOYMENT_TARGET)"
cargo rustc -p xo-ffi --lib --crate-type staticlib --profile "$PROFILE" --features ios-low-mem --target aarch64-apple-ios-sim

DEV_LIB="$ROOT_DIR/target/aarch64-apple-ios/$PROFILE/libxo_ffi.a"
SIM_LIB="$ROOT_DIR/target/aarch64-apple-ios-sim/$PROFILE/libxo_ffi.a"

# Prefer Rust's bundled llvm-nm (matches rustc's LLVM version, avoiding Apple nm
# "Unknown attribute kind" errors on prebuilt std/compiler_builtins bitcode).
RUST_SYSROOT="$(rustc --print sysroot)"
RUST_HOST="$(rustc -vV | awk '/^host:/ {print $2}')"
RUST_LLVM_NM="$RUST_SYSROOT/lib/rustlib/$RUST_HOST/bin/llvm-nm"
if [[ -x "$RUST_LLVM_NM" ]]; then
  NM_BIN="$RUST_LLVM_NM"
else
  NM_BIN="nm"
fi

echo "==> Verifying slice architectures and exported symbols (using $NM_BIN)"
lipo -info "$DEV_LIB"
lipo -info "$SIM_LIB"
ls -lh "$DEV_LIB" "$SIM_LIB"
NM_SYMS="$("$NM_BIN" -gU "$DEV_LIB")"
if grep -q "_ring_" <<<"$NM_SYMS"; then
  echo "ERROR: unexpected ring symbols found in libxo_ffi.a" >&2
  exit 1
fi
XO_SYMS="$(grep " _xo_ffi_" <<<"$NM_SYMS" || true)"
if [[ -z "$XO_SYMS" ]]; then
  echo "ERROR: no exported _xo_ffi_* symbols found in libxo_ffi.a" >&2
  exit 1
fi
printf '%s\n' "$XO_SYMS" | head -n 40 || true

echo "==> Packaging XoCore.xcframework"
mkdir -p "$OUT_DIR"
rm -rf "$OUT_DIR/XoCore.xcframework"
xcodebuild -create-xcframework \
  -library "$DEV_LIB" -headers "$INCLUDE_DIR" \
  -library "$SIM_LIB" -headers "$INCLUDE_DIR" \
  -output "$OUT_DIR/XoCore.xcframework"

echo "SUCCESS: $OUT_DIR/XoCore.xcframework"
