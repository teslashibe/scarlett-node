#!/usr/bin/env bash
# Camp native macOS release builder and signer.
#
# Builds the reviewed complete native runtime, builds the unsigned Tauri .app,
# imports the pinned self-signed-stable PKCS#12 identity into a temporary
# keychain (deleted in an EXIT trap and verified absent from the user keychain
# search list), signs the .app and .dmg, runs the DMG smoke check, and builds
# and tests the headless macOS bundle.
#
# Required environment:
#   RELEASE_VERSION          Desktop version matching tauri.conf.json
#   RELEASE_PLATFORM         darwin-arm64 or darwin-amd64
#   SCARLETT_MAC_P12_PATH    Path to PKCS#12 file (or SCARLETT_MAC_P12_BASE64)
#   SCARLETT_MAC_P12_PASSWORD Password for the PKCS#12 identity (never printed)
#   OUTPUT_DIR               Absolute directory to receive signed-<platform>/ and headless-<platform>/
set -euo pipefail

: "${RELEASE_VERSION:?RELEASE_VERSION is required}"
: "${RELEASE_PLATFORM:?RELEASE_PLATFORM is required}"
: "${SCARLETT_MAC_P12_PASSWORD:?SCARLETT_MAC_P12_PASSWORD is required}"
: "${OUTPUT_DIR:?OUTPUT_DIR is required}"

if [[ -z "${SCARLETT_MAC_P12_PATH:-}" && -z "${SCARLETT_MAC_P12_BASE64:-}" ]]; then
  echo 'Set SCARLETT_MAC_P12_PATH or SCARLETT_MAC_P12_BASE64' >&2
  exit 2
fi
if [[ "$OUTPUT_DIR" != /* ]]; then
  echo 'OUTPUT_DIR must be an absolute path' >&2
  exit 2
fi

case "$RELEASE_PLATFORM" in
  darwin-arm64) NATIVE_PLATFORM='darwin-arm64' ;;
  darwin-amd64) NATIVE_PLATFORM='darwin-x64' ;;
  *) echo "Unsupported RELEASE_PLATFORM: $RELEASE_PLATFORM" >&2; exit 2 ;;
esac

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

python3 desktop/scripts/release-manifest.py check-version "$RELEASE_VERSION"
PINNED_SHA1="$(python3 desktop/scripts/signing_identities.py get macos.sha1)"

umask 077
WORK="$(mktemp -d "${TMPDIR:-/tmp}/scarlett-camp-mac-XXXXXX")"
SIGNING_DIR="$WORK/signing"
KEYCHAIN="$SIGNING_DIR/release.keychain-db"

remove_keychain() {
  if [[ -e "$KEYCHAIN" ]]; then
    security delete-keychain "$KEYCHAIN"
  fi
  rm -rf "$SIGNING_DIR"
  # Read the list first: grep -q in a pipeline under pipefail can mask a match.
  local search_list
  search_list="$(security list-keychains -d user)"
  if grep -qF -- "$KEYCHAIN" <<< "$search_list"; then
    echo 'The signing keychain is still in the search list' >&2
    return 1
  fi
}

cleanup() {
  local status=$?
  remove_keychain || status=1
  rm -rf "$WORK"
  exit "$status"
}
trap cleanup EXIT

desktop/scripts/build-complete-runtime.sh "$NATIVE_PLATFORM" "$WORK/scarlett-runtime"
npm --prefix desktop ci --ignore-scripts
(
  cd desktop
  npm run tauri build -- --bundles app --no-sign --config src-tauri/tauri.complete.generated.json
)

mkdir -p "$SIGNING_DIR"
P12_COPY="$SIGNING_DIR/identity.p12"
if [[ -n "${SCARLETT_MAC_P12_PATH:-}" ]]; then
  if [[ ! -f "$SCARLETT_MAC_P12_PATH" || -L "$SCARLETT_MAC_P12_PATH" ]]; then
    echo 'SCARLETT_MAC_P12_PATH must be a regular file' >&2
    exit 2
  fi
  cp "$SCARLETT_MAC_P12_PATH" "$P12_COPY"
else
  printf '%s' "$SCARLETT_MAC_P12_BASE64" | base64 --decode > "$P12_COPY"
  unset SCARLETT_MAC_P12_BASE64
fi
chmod 600 "$P12_COPY"

desktop/scripts/import-macos-identity.sh "$P12_COPY" "$KEYCHAIN" "$PINNED_SHA1"

SIGNED_DIR="$OUTPUT_DIR/signed-$RELEASE_PLATFORM"
HEADLESS_DIR="$OUTPUT_DIR/headless-$RELEASE_PLATFORM"
mkdir -p "$WORK/release" "$SIGNED_DIR"

ditto "desktop/src-tauri/target/release/bundle/macos/Scarlett Node.app" "$WORK/release/Scarlett Node.app"
DMG_PATH="$SIGNED_DIR/Scarlett-Node-$RELEASE_VERSION-$RELEASE_PLATFORM.dmg"
SCARLETT_SIGNING_SCHEME=self-signed-stable \
SCARLETT_MAC_KEYCHAIN="$KEYCHAIN" \
  python3 desktop/scripts/sign-macos-bundle.py "$WORK/release/Scarlett Node.app" "$DMG_PATH"
cp "$WORK/release/Scarlett Node.app/Contents/Resources/runtime/COMPONENTS.json" "$SIGNED_DIR/COMPONENTS.json"

# Remove the temporary keychain before running smoke checks or headless builds.
remove_keychain

if [[ "${SCARLETT_SKIP_DMG_SMOKE:-0}" != "1" ]]; then
  SCARLETT_DISPOSABLE_RUNNER=1 desktop/scripts/smoke-macos-dmg.sh "$DMG_PATH" "$WORK/smoke"
fi

if [[ "${SCARLETT_SKIP_HEADLESS:-0}" != "1" ]]; then
  mkdir -p "$HEADLESS_DIR"
  scripts/package.sh "$RELEASE_VERSION" "$HEADLESS_DIR"
  scripts/test-install.sh "$HEADLESS_DIR"
fi

echo "Camp macOS release ready in $OUTPUT_DIR"
