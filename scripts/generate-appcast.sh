#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 3 ]]; then
  echo "Usage: $0 <version> <dmg-path> <out-appcast-xml> [download-url]" >&2
  exit 1
fi

VERSION="$1"
DMG_PATH="$2"
OUT_XML="$3"
DOWNLOAD_URL="${4:-https://github.com/femboyisp/yip-client/releases/download/v${VERSION}/$(basename "${DMG_PATH}")}"

if [[ ! -f "${DMG_PATH}" ]]; then
  echo "DMG not found: ${DMG_PATH}" >&2
  exit 1
fi

FILE_SIZE=$(wc -c < "${DMG_PATH}" | tr -d ' ')
PUB_DATE=$(date -u +"%a, %d %b %Y %H:%M:%S +0000")

ED_SIGNATURE_ATTR=""
if [[ -n "${SPARKLE_ED_PRIVATE_KEY:-}" ]] && command -v sign_update >/dev/null 2>&1; then
  ED_SIG=$(printf '%s' "${SPARKLE_ED_PRIVATE_KEY}" | sign_update --ed-key-file - "${DMG_PATH}" -p)
  ED_SIGNATURE_ATTR=" sparkle:edSignature=\"${ED_SIG}\""
fi

mkdir -p "$(dirname "${OUT_XML}")"
cat > "${OUT_XML}" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle" xmlns:dc="http://purl.org/dc/elements/1.1/">
  <channel>
    <title>YIP macOS Updates</title>
    <description>Post-quantum encrypted mesh client updates</description>
    <language>en</language>
    <item>
      <title>Version ${VERSION}</title>
      <pubDate>${PUB_DATE}</pubDate>
      <sparkle:version>${VERSION}</sparkle:version>
      <sparkle:shortVersionString>${VERSION}</sparkle:shortVersionString>
      <sparkle:minimumSystemVersion>14.0</sparkle:minimumSystemVersion>
      <enclosure url="${DOWNLOAD_URL}" length="${FILE_SIZE}" type="application/octet-stream"${ED_SIGNATURE_ATTR}/>
    </item>
  </channel>
</rss>
EOF

echo "Generated Sparkle appcast at ${OUT_XML}"
