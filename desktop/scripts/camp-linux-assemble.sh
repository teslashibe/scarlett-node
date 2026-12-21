#!/usr/bin/env bash
# Camp Linux release assembler (and optional headless-linux-amd64 builder + updater signer).
#
# Resolves the pinned open-agent-api v0.1.32 commit, optionally builds and tests
# the headless-linux-amd64 bundle, optionally signs installers and headless
# bundles with Tauri's minisign updater key, and runs release-manifest.py assemble.
#
# Required environment:
#   RELEASE_VERSION    Desktop version matching tauri.conf.json
#   NODE_COMMIT        40-hex commit SHA of scarlett-node
#   PROVENANCE_URI     Camp delivery provenance URI (camp://capybara-delivery/... or https://camp*.makesmores.com/...)
#   INPUTS_DIR         Directory containing signed-{darwin-arm64,darwin-amd64,windows-amd64}/ and headless-*/
#   OUTPUT_DIR         New absolute output directory for release-manifest.py assemble
#
# Optional environment:
#   CHANNEL                              Release channel (default: stable)
#   BUILD_HEADLESS_LINUX                 Set to 1 to build & test headless-linux-amd64 into $INPUTS_DIR/headless-linux-amd64
#   TAURI_SIGNING_PRIVATE_KEY            Minisign private key for updater signatures (optional)
#   TAURI_SIGNING_PRIVATE_KEY_PASSWORD   Password for TAURI_SIGNING_PRIVATE_KEY
set -euo pipefail

: "${RELEASE_VERSION:?RELEASE_VERSION is required}"
: "${NODE_COMMIT:?NODE_COMMIT is required}"
: "${PROVENANCE_URI:?PROVENANCE_URI is required}"
: "${INPUTS_DIR:?INPUTS_DIR is required}"
: "${OUTPUT_DIR:?OUTPUT_DIR is required}"

CHANNEL="${CHANNEL:-stable}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

python3 desktop/scripts/release-manifest.py check-version "$RELEASE_VERSION"

MODEL_API_COMMIT="$(git ls-remote https://github.com/teslashibe/open-agent-api.git 'refs/tags/v0.1.32^{}' | cut -f1)"
if [[ "$MODEL_API_COMMIT" != "3a2559dbe65c85a051de40e2bbafc2639fb99e73" ]]; then
  echo "Unexpected open-agent-api v0.1.32 commit: $MODEL_API_COMMIT" >&2
  exit 1
fi

if [[ "${BUILD_HEADLESS_LINUX:-0}" == "1" ]]; then
  HEADLESS_LINUX="$INPUTS_DIR/headless-linux-amd64"
  mkdir -p "$HEADLESS_LINUX"
  scripts/package.sh "$RELEASE_VERSION" "$HEADLESS_LINUX"
  scripts/test-install.sh "$HEADLESS_LINUX"
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/scarlett-camp-assemble-XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

SIGNATURES_ARG=()
if [[ -n "${TAURI_SIGNING_PRIVATE_KEY:-}" ]]; then
  if [[ -z "${TAURI_SIGNING_PRIVATE_KEY_PASSWORD:-}" ]]; then
    echo 'TAURI_SIGNING_PRIVATE_KEY is set without TAURI_SIGNING_PRIVATE_KEY_PASSWORD' >&2
    exit 1
  fi
  SIG_DIR="$WORK/updater-signatures"
  mkdir -p "$SIG_DIR"
  files=("$INPUTS_DIR"/signed-*/*.dmg "$INPUTS_DIR"/signed-*/*.exe "$INPUTS_DIR"/headless-*/*.tar.gz)
  if [[ ${#files[@]} -ne 6 ]]; then
    echo 'Expected three installers and three headless bundles for updater signing' >&2
    exit 1
  fi
  for file in "${files[@]}"; do
    case "$file" in
      *.dmg) name="Scarlett-Node-$RELEASE_VERSION-$(basename "$(dirname "$file")" | sed 's/^signed-//').dmg" ;;
      *.exe) name="Scarlett-Node-$RELEASE_VERSION-windows-amd64.exe" ;;
      *) name="$(basename "$file")" ;;
    esac
    cp "$file" "$SIG_DIR/$name"
    (cd desktop && npx --no-install tauri signer sign --app-version "$RELEASE_VERSION" "$SIG_DIR/$name" > /dev/null)
    rm "$SIG_DIR/$name"
  done
  python3 desktop/scripts/release-manifest.py verify-signatures \
    --version "$RELEASE_VERSION" \
    --inputs "$INPUTS_DIR" \
    --signatures "$SIG_DIR"
  SIGNATURES_ARG=(--signatures "$SIG_DIR")
fi

HEADLESS_ARGS=()
for platform in linux-amd64 darwin-arm64 darwin-amd64; do
  if [[ -d "$INPUTS_DIR/headless-$platform" ]]; then
    HEADLESS_ARGS+=(--headless-"$platform" "$INPUTS_DIR/headless-$platform")
  fi
done

python3 desktop/scripts/release-manifest.py assemble \
  --version "$RELEASE_VERSION" \
  --channel "$CHANNEL" \
  --node-commit "$NODE_COMMIT" \
  --model-api-commit "$MODEL_API_COMMIT" \
  --workflow-run "$PROVENANCE_URI" \
  --darwin-arm64 "$INPUTS_DIR/signed-darwin-arm64" \
  --darwin-amd64 "$INPUTS_DIR/signed-darwin-amd64" \
  --windows-amd64 "$INPUTS_DIR/signed-windows-amd64" \
  "${HEADLESS_ARGS[@]}" \
  "${SIGNATURES_ARG[@]}" \
  --output "$OUTPUT_DIR"

echo "Camp release assembled in $OUTPUT_DIR"
