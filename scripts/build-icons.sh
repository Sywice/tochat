#!/usr/bin/env bash
# Regenerate Tauri launcher icons from the two source SVGs.
#
# The chat bubble is based on Lucide's "message-circle" icon, licensed ISC.
# The iOS source is full-bleed because iOS applies its own rounded mask;
# macOS/desktop uses the pre-rounded artwork.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/client"

cargo tauri icon app-icon.svg --ios-color '#6366f1'

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cargo tauri icon app-icon-ios.svg -o "$TMP" --ios-color '#6366f1' >/dev/null
cp -R "$TMP/ios/." src-tauri/icons/ios/

if [ -d src-tauri/gen/apple/Assets.xcassets/AppIcon.appiconset ]; then
    cp -R src-tauri/icons/ios/. src-tauri/gen/apple/Assets.xcassets/AppIcon.appiconset/
fi
if [ -d src-tauri/gen/android/app/src/main/res ]; then
    cp -R src-tauri/icons/android/. src-tauri/gen/android/app/src/main/res/
fi

echo "Icons regenerated in $ROOT/client/src-tauri/icons"