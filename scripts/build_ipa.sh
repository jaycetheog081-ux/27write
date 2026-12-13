#!/bin/bash
# build_ipa.sh — build 27write and package it.
#   unsigned (default): installable only on jailbroken / TrollStore devices
#   signed:   DEVELOPMENT_TEAM=ABCDE12345 ./scripts/build_ipa.sh
#             needs a provisioning profile for ai.aginor.write27 on the machine
set -euo pipefail

SCHEME=twentysevenwrite
APP_NAME=27write
BUNDLE_ID=ai.aginor.write27

command -v xcodegen >/dev/null || { echo "xcodegen missing (brew install xcodegen)" >&2; exit 1; }
./scripts/fetch_deps.sh
xcodegen generate

rm -rf build Payload "${APP_NAME}.ipa"
mkdir -p build Payload

SIGN_ARGS=(CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="")
if [ -n "${DEVELOPMENT_TEAM:-}" ]; then
    echo "signing with team ${DEVELOPMENT_TEAM}"
    SIGN_ARGS=(-allowProvisioningUpdates "DEVELOPMENT_TEAM=${DEVELOPMENT_TEAM}"
               CODE_SIGN_STYLE=Automatic "PRODUCT_BUNDLE_IDENTIFIER=${BUNDLE_ID}")
fi

xcodebuild \
  -project "${SCHEME}.xcodeproj" \
  -scheme "${SCHEME}" \
  -configuration Release \
  -sdk iphoneos \
  -derivedDataPath build \
  ARCHS=arm64 ONLY_ACTIVE_ARCH=NO \
  "${SIGN_ARGS[@]}" \
  build

APP=$(find build -name "${APP_NAME}.app" -maxdepth 6 -type d | head -1)
[ -n "$APP" ] || { echo "app bundle not produced" >&2; exit 1; }

cp -R "$APP" Payload/

if [ -z "${DEVELOPMENT_TEAM:-}" ]; then
    codesign --remove-signature "Payload/${APP_NAME}.app" 2>/dev/null || true
fi

# zip from the repo root so the archive keeps the Payload/ prefix an .ipa needs
zip -qry "${APP_NAME}.ipa" Payload

echo "built ${APP_NAME}.ipa"
ls -lh "${APP_NAME}.ipa"
shasum -a 256 "${APP_NAME}.ipa"
