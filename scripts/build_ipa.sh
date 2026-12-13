#!/bin/bash
# build_ipa.sh — unsigned .ipa from a checkout. Needs Xcode + xcodegen.
# On CI this is what the ipa job runs; locally: ./scripts/build_ipa.sh
set -euo pipefail

SCHEME=twentysevenwrite
APP_NAME=27write

command -v xcodegen >/dev/null || { echo "xcodegen missing (brew install xcodegen)" >&2; exit 1; }
xcodegen generate

rm -rf build Payload "${APP_NAME}.ipa"
mkdir -p build Payload

xcodebuild \
  -project "${SCHEME}.xcodeproj" \
  -scheme "${SCHEME}" \
  -configuration Release \
  -sdk iphoneos \
  -derivedDataPath build \
  ARCHS=arm64 ONLY_ACTIVE_ARCH=NO \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" \
  build

APP=$(find build -name "${APP_NAME}.app" -maxdepth 6 -type d | head -1)
[ -n "$APP" ] || { echo "app bundle not produced" >&2; exit 1; }

cp -R "$APP" Payload/
# strip any stray signature so the ipa is honestly unsigned
codesign --remove-signature "Payload/${APP_NAME}.app" 2>/dev/null || true
(cd Payload && zip -qry "../${APP_NAME}.ipa" "${APP_NAME}.app")

echo "built ${APP_NAME}.ipa"
ls -lh "${APP_NAME}.ipa"
shasum -a 256 "${APP_NAME}.ipa"
