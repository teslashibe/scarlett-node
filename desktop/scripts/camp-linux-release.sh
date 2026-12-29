#!/usr/bin/env bash
# Camp Linux release build: the headless linux-amd64 bundle (k8s-control#4710).
#
# The desktop release lane runs this as a check pod build at the merge commit
# (the release helper's release_build "linux", k8s-control#4709), with the
# scarlett-node check's kits. It builds scripts/package.sh's
# scarlett-node-<version>-linux-amd64.tar.gz and its .sha256, runs
# scripts/test-install.sh on them, and leaves exactly those two files in
# OUTPUT_DIR, which the helper takes back as one tar and has signed for the
# updater. It signs nothing and refuses to start with a signing variable in its
# environment. No git: the pod checked out NODE_COMMIT.
#
# Environment:
#   RELEASE_VERSION  Desktop version matching tauri.conf.json
#   NODE_COMMIT      40-hex scarlett-node commit this tree is checked out at
#   OUTPUT_DIR       Absolute, new or empty directory (the pod's <tree>/.camp-out)
set -euo pipefail

SECRET_ENV='SCARLETT_MAC_P12|SCARLETT_WINDOWS_PFX|TAURI_SIGNING|SCARLETT_UPDATER_MINISIGN|APPLE_SIGNING|APPLE_ID|APPLE_PASSWORD|SCARLETT_NOTARY|SIGNTOOL|KEYCHAIN|PASSWORD'
leaked="$(compgen -e | LC_ALL=C grep -iE "$SECRET_ENV" || true)"
if [[ -n "$leaked" ]]; then
  echo "Refusing to start: signing variables in the environment ($(echo $leaked)). This build never signs." >&2
  exit 2
fi

: "${RELEASE_VERSION:?RELEASE_VERSION is required}"
: "${NODE_COMMIT:?NODE_COMMIT is required}"
: "${OUTPUT_DIR:?OUTPUT_DIR is required}"
if [[ ! "$NODE_COMMIT" =~ ^[0-9a-f]{40}$ ]]; then
  echo 'NODE_COMMIT must be a full 40-hex commit id' >&2
  exit 2
fi
if [[ "$OUTPUT_DIR" != /* ]]; then
  echo 'OUTPUT_DIR must be an absolute path' >&2
  exit 2
fi
if [[ -e "$OUTPUT_DIR" || -L "$OUTPUT_DIR" ]]; then
  if [[ -L "$OUTPUT_DIR" || ! -d "$OUTPUT_DIR" || -n "$(ls -A "$OUTPUT_DIR")" ]]; then
    echo 'OUTPUT_DIR must be a new or empty directory' >&2
    exit 2
  fi
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

python3 desktop/scripts/release-manifest.py check-version "$RELEASE_VERSION"

echo "Camp Linux release build: $RELEASE_VERSION linux-amd64 at $NODE_COMMIT"
mkdir -p "$OUTPUT_DIR"
scripts/package.sh "$RELEASE_VERSION" "$OUTPUT_DIR"
scripts/test-install.sh "$OUTPUT_DIR"

BUNDLE="scarlett-node-$RELEASE_VERSION-linux-amd64.tar.gz"
chmod 0644 "$OUTPUT_DIR/$BUNDLE" "$OUTPUT_DIR/$BUNDLE.sha256"
if [[ "$(ls -A "$OUTPUT_DIR" | LC_ALL=C sort | tr '\n' ' ')" != "$BUNDLE $BUNDLE.sha256 " ]]; then
  echo "OUTPUT_DIR does not hold exactly $BUNDLE and $BUNDLE.sha256" >&2
  exit 1
fi
echo "Camp Linux release build ready in $OUTPUT_DIR"
