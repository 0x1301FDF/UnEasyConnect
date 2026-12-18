#!/bin/bash
# Run only on an ephemeral macOS runner. Never enable shell tracing here.
set -euo pipefail
umask 077
: "${RUNNER_TEMP:?}" "${APPLE_CERTIFICATE_P12:?}" "${APPLE_CERTIFICATE_PASSWORD:?}"
: "${APPLE_ID:?}" "${APPLE_APP_PASSWORD:?}" "${APPLE_TEAM_ID:?}"

keychain="$RUNNER_TEMP/release.keychain-db"
password=$(openssl rand -hex 32)
p12=$(mktemp "$RUNNER_TEMP/certificate.XXXXXX")
trap 'rm -f "$p12"' EXIT
printf '%s' "$APPLE_CERTIFICATE_P12" | base64 -D > "$p12"
security create-keychain -p "$password" "$keychain"
security set-keychain-settings -lut 14400 "$keychain"
security unlock-keychain -p "$password" "$keychain"
security import "$p12" -f pkcs12 -x -k "$keychain" -P "$APPLE_CERTIFICATE_PASSWORD" -T /usr/bin/codesign
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$password" "$keychain" >/dev/null
security list-keychains -d user -s "$keychain"
security find-identity -v -p codesigning "$keychain" | grep -F 'Developer ID Application:' | grep -F "($APPLE_TEAM_ID)"
xcrun notarytool store-credentials UnEasyConnect --keychain "$keychain" \
  --apple-id "$APPLE_ID" --team-id "$APPLE_TEAM_ID" --password "$APPLE_APP_PASSWORD"
