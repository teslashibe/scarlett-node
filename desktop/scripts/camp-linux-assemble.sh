#!/usr/bin/env bash
# Camp Linux release assembler (and optional headless-linux-amd64 builder + updater signer).
#
# Resolves the pinned open-agent-api v0.1.32 commit, optionally builds and tests
# the headless-linux-amd64 bundle, optionally signs installers and headless
# bundles with Tauri's minisign updater key, and runs release-manifest.py assemble.
#
# Lane mode (k8s-control#4710): the desktop release lane's assembly, a check pod
# build the release helper queues with PROVENANCE_URI
# camp://capybara-delivery/desktop-release-<id> (release_build "assemble",
# k8s-control#4709), or any run with UPDATER_SIGNATURES_DIR set. The helper's
# signer already signed the six files for the updater, so lane mode reads no
# key: it requires UPDATER_SIGNATURES_DIR (the helper's <name>.sig files),
# refuses to start with a signing variable in its environment, builds nothing,
# verifies the signatures over INPUTS_DIR and assembles all three headless
# bundles with them. OUTPUT_DIR then holds release/
# (the six files, manifest.json, provenance.json, changelog.json), SHA256SUMS and
# evidence/release-notes.md, which the helper checks against the signed set.
#
# Required environment:
#   RELEASE_VERSION    Desktop version matching tauri.conf.json
#   NODE_COMMIT        40-hex commit SHA of scarlett-node
#   PROVENANCE_URI     Camp delivery provenance URI (camp://capybara-delivery/... or https://camp*.makesmores.com/...)
#   INPUTS_DIR         Directory containing signed-{darwin-arm64,darwin-amd64,windows-amd64}/ and headless-*/
#   OUTPUT_DIR         New absolute output directory for release-manifest.py assemble
#
# Lane mode also requires:
#   UPDATER_SIGNATURES_DIR               Absolute directory of <release file>.sig, one per installer and headless bundle
#
# Optional environment (outside lane mode):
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

# The helper's run id names the lane (desktop-release-<time>-<hex>), and its
# check pod always sets UPDATER_SIGNATURES_DIR (release_build inputs_env).
LANE=0
case "$PROVENANCE_URI" in
  camp://capybara-delivery/desktop-release-*) LANE=1 ;;
esac
if [[ -n "${UPDATER_SIGNATURES_DIR:-}" ]]; then
  LANE=1
fi
if [[ "$LANE" == "1" ]]; then
  # Names only, never values.
  leaked="$(compgen -e | LC_ALL=C grep -iE 'SCARLETT_MAC_P12|SCARLETT_WINDOWS_PFX|TAURI_SIGNING|SCARLETT_UPDATER_MINISIGN|SCARLETT_SIGNING|APPLE_SIGNING|APPLE_ID|APPLE_PASSWORD|SCARLETT_NOTARY|SIGNTOOL|KEYCHAIN|PASSWORD' || true)"
  if [[ -n "$leaked" ]]; then
    echo "Refusing to start: signing variables in the environment ($(echo $leaked)). The lane's assembly reads no key." >&2
    exit 2
  fi
  if [[ -n "${BUILD_HEADLESS_LINUX:-}" || -n "${CHANNEL:-}" ]]; then
    echo 'The lane assembles the stable release it was given: BUILD_HEADLESS_LINUX and CHANNEL are not lane inputs' >&2
    exit 2
  fi
  if [[ -z "${UPDATER_SIGNATURES_DIR:-}" ]]; then
    echo 'Lane mode requires UPDATER_SIGNATURES_DIR: the helper signs the release for the updater, and this assembly reads no key' >&2
    exit 2
  fi
  if [[ "$UPDATER_SIGNATURES_DIR" != /* || -L "$UPDATER_SIGNATURES_DIR" || ! -d "$UPDATER_SIGNATURES_DIR" ]]; then
    echo 'UPDATER_SIGNATURES_DIR must be an absolute directory' >&2
    exit 2
  fi
  for input in signed-darwin-arm64 signed-darwin-amd64 signed-windows-amd64 headless-linux-amd64 headless-darwin-arm64 headless-darwin-amd64; do
    if [[ -L "$INPUTS_DIR/$input" || ! -d "$INPUTS_DIR/$input" ]]; then
      echo "INPUTS_DIR has no $input/: the lane assembles all three installers and all three headless bundles" >&2
      exit 2
    fi
  done
fi

CHANNEL="${CHANNEL:-stable}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

python3 desktop/scripts/release-manifest.py check-version "$RELEASE_VERSION"

MODEL_API_COMMIT="$(python3 desktop/scripts/release-manifest.py resolve-model-api-commit)"

if [[ "${BUILD_HEADLESS_LINUX:-0}" == "1" ]]; then
  HEADLESS_LINUX="$INPUTS_DIR/headless-linux-amd64"
  mkdir -p "$HEADLESS_LINUX"
  scripts/package.sh "$RELEASE_VERSION" "$HEADLESS_LINUX"
  scripts/test-install.sh "$HEADLESS_LINUX"
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/scarlett-camp-assemble-XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

SIGNATURES_ARG=()
if [[ "$LANE" == "1" ]]; then
  python3 desktop/scripts/release-manifest.py verify-signatures \
    --version "$RELEASE_VERSION" \
    --inputs "$INPUTS_DIR" \
    --signatures "$UPDATER_SIGNATURES_DIR"
  SIGNATURES_ARG=(--signatures "$UPDATER_SIGNATURES_DIR")
elif [[ -n "${TAURI_SIGNING_PRIVATE_KEY:-}" ]]; then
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
  ${HEADLESS_ARGS[@]+"${HEADLESS_ARGS[@]}"} \
  ${SIGNATURES_ARG[@]+"${SIGNATURES_ARG[@]}"} \
  --output "$OUTPUT_DIR"

if [[ -e "$OUTPUT_DIR" ]]; then chmod -R a+rX "$OUTPUT_DIR"; fi
echo "Camp release assembled in $OUTPUT_DIR"
