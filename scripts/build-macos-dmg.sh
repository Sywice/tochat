#!/usr/bin/env bash
# Build an unsigned/ad-hoc signed universal DMG for local distribution.
#
# This does NOT notarize the app. macOS Gatekeeper will still warn on first
# launch after the DMG is downloaded; users must use "Open Anyway" or
# remove the quarantine attribute themselves. A Developer ID certificate and
# notarization are required to avoid that warning.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/client"

# CI=true makes the Tauri DMG bundler skip the Finder AppleScript step, which
# otherwise fails on machines without Finder automation permission.
CI=true cargo tauri build \
  --target universal-apple-darwin \
  --bundles dmg \
  --config '{"bundle":{"macOS":{"signingIdentity":"-"}}}'

echo
echo "DMG: $ROOT/client/src-tauri/target/universal-apple-darwin/release/bundle/dmg/ToChat_0.1.0_universal.dmg"