#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-${ROOT_DIR}/gen/apple/YipCore.xcframework}"
HEADERS_DIR="${ROOT_DIR}/gen/apple/CYipCore/include"
WORK_DIR="${ROOT_DIR}/target/apple-xcframework"

TARGETS=(
  "aarch64-apple-ios"
  "aarch64-apple-ios-sim"
  "aarch64-apple-darwin"
  "x86_64-apple-darwin"
)

echo "Building yip-core staticlib for Apple targets..."
for target in "${TARGETS[@]}"; do
  rustup target add "${target}" >/dev/null 2>&1 || true
  cargo build -p yip-core --release --target "${target}"
done

rm -rf "${WORK_DIR}" "${OUT_DIR}"
mkdir -p "${WORK_DIR}/macos-universal"

# Combine arm64 + x86_64 macOS slices into one fat static library
lipo -create \
  "${ROOT_DIR}/target/aarch64-apple-darwin/release/libyip_core.a" \
  "${ROOT_DIR}/target/x86_64-apple-darwin/release/libyip_core.a" \
  -output "${WORK_DIR}/macos-universal/libyip_core.a"

xcodebuild -create-xcframework \
  -library "${ROOT_DIR}/target/aarch64-apple-ios/release/libyip_core.a" \
  -headers "${HEADERS_DIR}" \
  -library "${ROOT_DIR}/target/aarch64-apple-ios-sim/release/libyip_core.a" \
  -headers "${HEADERS_DIR}" \
  -library "${WORK_DIR}/macos-universal/libyip_core.a" \
  -headers "${HEADERS_DIR}" \
  -output "${OUT_DIR}"

echo "Created XCFramework at ${OUT_DIR}"
