#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${1:-0.2.1}"
OUT_DIR="${2:-${ROOT_DIR}/dist-release}"
APP_NAME="YIP"
APP_BUNDLE="${OUT_DIR}/${APP_NAME}.app"
DMG_NAME="${APP_NAME}-${VERSION}-macos-universal.dmg"
DMG_PATH="${OUT_DIR}/${DMG_NAME}"

mkdir -p "${OUT_DIR}"

# 1. Build universal Apple XCFramework
"${ROOT_DIR}/scripts/build-apple-xcframework.sh"

# 2. Build macOS app & system extension targets
xcodebuild build -scheme YipApp -destination 'generic/platform=macOS' -configuration Release CODE_SIGNING_ALLOWED=NO
xcodebuild build -scheme YipPacketTunnel -destination 'generic/platform=macOS' -configuration Release CODE_SIGNING_ALLOWED=NO

# 3. Assemble YIP.app bundle with LaunchDaemon & SystemExtension resources
rm -rf "${APP_BUNDLE}"
mkdir -p "${APP_BUNDLE}/Contents/MacOS" \
         "${APP_BUNDLE}/Contents/Resources" \
         "${APP_BUNDLE}/Contents/Library/SystemExtensions" \
         "${APP_BUNDLE}/Contents/Library/LaunchDaemons"

sed "s/\${SPARKLE_PUBLIC_ED_KEY}/${SPARKLE_PUBLIC_ED_KEY:-}/g" \
  "${ROOT_DIR}/packaging/macos/Info-macOS.plist" > "${APP_BUNDLE}/Contents/Info.plist"

cp "${ROOT_DIR}/packaging/macos/com.femboyisp.yip.yipd.plist" \
   "${APP_BUNDLE}/Contents/Library/LaunchDaemons/"

# Copy built macOS library/binary artifacts if present in DerivedData
DERIVED_PRODUCTS=$(xcodebuild -scheme YipApp -destination 'generic/platform=macOS' -configuration Release -showBuildSettings 2>/dev/null | awk -F ' = ' '/BUILT_PRODUCTS_DIR/{print $2; exit}')
if [[ -n "${DERIVED_PRODUCTS}" && -d "${DERIVED_PRODUCTS}" ]]; then
  if [[ -f "${DERIVED_PRODUCTS}/YipApp" ]]; then
    cp "${DERIVED_PRODUCTS}/YipApp" "${APP_BUNDLE}/Contents/MacOS/YIP"
  fi
fi

# 4. Developer ID signing with Hardened Runtime (when APPLE_DEVELOPER_ID_SIGNING_IDENTITY is set)
if [[ -n "${APPLE_DEVELOPER_ID_SIGNING_IDENTITY:-}" ]]; then
  echo "Signing ${APP_BUNDLE} with Developer ID: ${APPLE_DEVELOPER_ID_SIGNING_IDENTITY}"
  codesign --force --options runtime --timestamp \
    --entitlements "${ROOT_DIR}/packaging/macos/YipApp-DeveloperID.entitlements" \
    --sign "${APPLE_DEVELOPER_ID_SIGNING_IDENTITY}" \
    "${APP_BUNDLE}"
  codesign --verify --deep --strict --verbose=2 "${APP_BUNDLE}"
fi

# 5. Create compressed DMG
rm -f "${DMG_PATH}"
hdiutil create -volname "${APP_NAME}" -srcfolder "${APP_BUNDLE}" -ov -format UDZO "${DMG_PATH}"

if [[ -n "${APPLE_DEVELOPER_ID_SIGNING_IDENTITY:-}" ]]; then
  codesign --force --timestamp --sign "${APPLE_DEVELOPER_ID_SIGNING_IDENTITY}" "${DMG_PATH}"
fi

# 6. Notarise & Staple when Apple Notary API credentials are configured
if [[ -n "${APPLE_NOTARY_KEY_PATH:-}" && -n "${APPLE_NOTARY_KEY_ID:-}" && -n "${APPLE_NOTARY_ISSUER_ID:-}" ]]; then
  echo "Submitting ${DMG_PATH} for Apple notarisation..."
  xcrun notarytool submit "${DMG_PATH}" \
    --key "${APPLE_NOTARY_KEY_PATH}" \
    --key-id "${APPLE_NOTARY_KEY_ID}" \
    --issuer "${APPLE_NOTARY_ISSUER_ID}" \
    --wait
  xcrun stapler staple "${DMG_PATH}"
  xcrun stapler validate "${DMG_PATH}"
fi

# 7. Generate Sparkle 2 appcast
"${ROOT_DIR}/scripts/generate-appcast.sh" "${VERSION}" "${DMG_PATH}" "${OUT_DIR}/appcast.xml"

echo "Packaged macOS DMG at ${DMG_PATH}"
