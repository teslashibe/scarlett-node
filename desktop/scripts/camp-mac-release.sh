#!/usr/bin/env bash
# Camp native macOS release build: lane mode, builds only (k8s-control#4710).
#
# camp-mac-1's root runs this as camp-release (k8s-control#4707), with no
# signing variable in its environment, and signs afterwards itself: the app and
# the DMG with the pinned identity, then its own signed record of every file.
# So this script never signs. It calls no sudo, touches no keychain and reads no
# PKCS#12, and it refuses to start when a signing variable is in its environment.
#
#  1. The release gate (em-smore, Q6): desktop/src-tauri `cargo check --locked`
#     and `cargo test --locked -- --test-threads=4` at the checked-out head, with
#     the tracked files unchanged, before the app is built. Any failure ends the
#     script non-zero, so root signs nothing.
#  2. The complete runtime and the unsigned app:
#     `tauri build --target <triple> --bundles app --no-sign`.
#  3. The headless bundle for RELEASE_PLATFORM (scripts/package.sh) and its
#     install test (scripts/test-install.sh).
#  4. OUTPUT_DIR then holds exactly what root collects, each file a fresh copy
#     with one link:
#       unsigned-<platform>/Scarlett Node.app
#       headless-<platform>/scarlett-node-<version>-<platform>.tar.gz and .sha256
#  5. Its last three lines are the gate, which root reads from its own build log
#     into its signed record:
#       camp-gate: desktop/src-tauri cargo-check passed <head sha>
#       camp-gate: desktop/src-tauri cargo-test passed <head sha>
#       camp-gate: toolchain <the rustc --version line cargo ran>
#
# darwin-amd64 builds natively under Rosetta: the whole script runs again under
# `arch -x86_64`, so the build, the headless bundle and its install test (the
# amd64 smoke) all run as x86_64. It stops before building unless Node, Go and
# Rust there are x86_64 (the complete runtime and package.sh build only for the
# native platform).
#
# Rust: desktop/src-tauri/rust-toolchain.toml names the channel. With rustup it
# selects that toolchain. Without rustup (the lane's kit), the toolchain on PATH
# must be that channel. A kit unpacked as Rust's standalone tarball
# (RUST_KIT_ROOT, and RUST_STD_X86_64_DARWIN for the x86_64 std) has rustc,
# cargo and std in separate trees: they are merged into one sysroot here.
# The complete runtime's build calls `cargo +<channel>` and `rustc +<channel>`:
# without rustup, small wrappers take that selector for the pinned channel only.
#
# Environment (root sets all but ARTIFACTS):
#   RELEASE_VERSION    Desktop version matching tauri.conf.json
#   RELEASE_PLATFORM   darwin-arm64 or darwin-amd64
#   OUTPUT_DIR         Absolute, empty directory (default: $ARTIFACTS)
#   RELEASE_REQUEST_ID The mac_release request (logged only)
set -euo pipefail

# Names only, never values. The same names root refuses (camp_scarlett_release.py
# SECRET_ENV), and the other lanes' keys.
SECRET_ENV='SCARLETT_MAC_P12|SCARLETT_WINDOWS_PFX|TAURI_SIGNING|SCARLETT_UPDATER_MINISIGN|APPLE_SIGNING|APPLE_ID|APPLE_PASSWORD|SCARLETT_NOTARY|SIGNTOOL|KEYCHAIN|PASSWORD'
leaked="$(compgen -e | LC_ALL=C grep -iE "$SECRET_ENV" || true)"
if [[ -n "$leaked" ]]; then
  echo "Refusing to start: signing variables in the environment ($(echo $leaked)). Root signs; this build never does." >&2
  exit 2
fi

OUTPUT_DIR="${OUTPUT_DIR:-${ARTIFACTS:-}}"
: "${RELEASE_VERSION:?RELEASE_VERSION is required}"
: "${RELEASE_PLATFORM:?RELEASE_PLATFORM is required}"
: "${OUTPUT_DIR:?OUTPUT_DIR (or ARTIFACTS) is required}"
if [[ "$OUTPUT_DIR" != /* ]]; then
  echo 'OUTPUT_DIR must be an absolute path' >&2
  exit 2
fi

case "$RELEASE_PLATFORM" in
  darwin-arm64) NATIVE_PLATFORM='darwin-arm64'; TRIPLE='aarch64-apple-darwin'; ARCH='arm64'; NODE_ARCH='arm64'; GO_ARCH='arm64' ;;
  darwin-amd64) NATIVE_PLATFORM='darwin-x64'; TRIPLE='x86_64-apple-darwin'; ARCH='x86_64'; NODE_ARCH='x64'; GO_ARCH='amd64' ;;
  *) echo "Unsupported RELEASE_PLATFORM: $RELEASE_PLATFORM" >&2; exit 2 ;;
esac

# darwin-amd64: everything below runs as x86_64 (Rosetta), once.
if [[ "$(uname -m)" != "$ARCH" ]]; then
  if [[ "${CAMP_MAC_RELEASE_ARCH:-}" == "$ARCH" ]]; then
    echo "arch -$ARCH did not give an $ARCH shell" >&2
    exit 2
  fi
  export CAMP_MAC_RELEASE_ARCH="$ARCH"
  exec arch "-$ARCH" /bin/bash "${BASH_SOURCE[0]}" "$@"
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

if [[ -e "$OUTPUT_DIR" ]]; then
  if [[ -L "$OUTPUT_DIR" || ! -d "$OUTPUT_DIR" || -n "$(ls -A "$OUTPUT_DIR")" ]]; then
    echo 'OUTPUT_DIR must be a new or empty directory' >&2
    exit 2
  fi
fi

HEAD_SHA="$(git rev-parse --verify 'HEAD^{commit}')"
if [[ ! "$HEAD_SHA" =~ ^[0-9a-f]{40}$ ]]; then
  echo 'The checked-out head is not a full commit id' >&2
  exit 2
fi
echo "Camp macOS release build: $RELEASE_VERSION $RELEASE_PLATFORM at $HEAD_SHA (${RELEASE_REQUEST_ID:-no request id})"

python3 desktop/scripts/release-manifest.py check-version "$RELEASE_VERSION"

umask 077
WORK="$(mktemp -d "${TMPDIR:-/tmp}/scarlett-camp-mac-XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# -- Rust: the pinned channel, one sysroot, and rustup's selector without rustup --
RUST_CHANNEL="$(sed -n 's/^channel = "\([0-9][0-9.]*\)"$/\1/p' desktop/src-tauri/rust-toolchain.toml)"
if [[ ! "$RUST_CHANNEL" =~ ^[0-9]+\.[0-9]+$ ]]; then
  echo 'desktop/src-tauri/rust-toolchain.toml names no channel' >&2
  exit 2
fi
if command -v rustup > /dev/null 2>&1; then
  # rustup reads rust-toolchain.toml from the working directory, and cargo runs
  # from the repository root: name the channel for every proxy instead.
  export RUSTUP_TOOLCHAIN="$RUST_CHANNEL"
else
  if [[ -n "${RUST_KIT_ROOT:-}" ]]; then
    # Rust's standalone tarball: rustc/, cargo/ and rust-std-<target>/ side by
    # side, and rustc finds std only in its own sysroot (the folder above its bin/).
    for tool in rustc/bin/rustc cargo/bin/cargo; do
      if [[ ! -x "$RUST_KIT_ROOT/$tool" ]]; then
        echo "RUST_KIT_ROOT has no $tool" >&2
        exit 2
      fi
    done
    RUST_HOME="$WORK/rust"
    mkdir -p "$RUST_HOME"
    cp -R "$RUST_KIT_ROOT/rustc/." "$RUST_HOME/"
    cp "$RUST_KIT_ROOT/cargo/bin/cargo" "$RUST_HOME/bin/cargo"
    mkdir -p "$RUST_HOME/lib/rustlib"
    std_roots=("$RUST_KIT_ROOT")
    if [[ -n "${RUST_STD_X86_64_DARWIN:-}" ]]; then
      std_roots+=("$RUST_STD_X86_64_DARWIN")
    fi
    for std_root in "${std_roots[@]}"; do
      for std in "$std_root"/rust-std-*/lib/rustlib/*/; do
        if [[ -d "$std" ]]; then
          cp -R "${std%/}" "$RUST_HOME/lib/rustlib/"
        fi
      done
    done
    RUST_BIN="$RUST_HOME/bin"
  else
    RUST_BIN="$(cd "$(dirname "$(command -v rustc)")" && pwd)"
  fi
  mkdir -p "$WORK/bin"
  for tool in cargo rustc rustdoc; do
    [[ -x "$RUST_BIN/$tool" ]] || continue
    cat > "$WORK/bin/$tool" <<SHIM
#!/bin/sh
# rustup's toolchain selector, for the one pinned channel this lane has.
case "\$1" in
  +$RUST_CHANNEL) shift ;;
  +*) echo "$tool: only Rust $RUST_CHANNEL is installed here, not \$1" >&2; exit 2 ;;
esac
exec "$RUST_BIN/$tool" "\$@"
SHIM
    chmod 755 "$WORK/bin/$tool"
  done
  export PATH="$WORK/bin:$PATH"
fi

# The toolchain cargo runs from the repository root, as the gate does.
TOOLCHAIN="$(rustc --version)"
# Root's GATE_TOOLCHAIN form, on one line (no pipe: grep -q under pipefail can mask a match).
if [[ "$TOOLCHAIN" == *$'\n'* ]] || ! LC_ALL=C grep -qxE 'rustc [0-9]+\.[0-9]+\.[0-9]+[ -~]{0,100}' <<< "$TOOLCHAIN"; then
  echo "rustc --version printed something other than one rustc line" >&2
  exit 1
fi
case "$TOOLCHAIN" in
  "rustc $RUST_CHANNEL."*) ;;
  *) echo "$TOOLCHAIN is not the pinned Rust $RUST_CHANNEL (desktop/src-tauri/rust-toolchain.toml)" >&2; exit 1 ;;
esac

# The native platform: the complete runtime and package.sh build only for it.
GOT_NODE="$(node -p process.arch)"
GOT_RUST="$(rustc -vV | sed -n 's/^host: //p')"
GOT_GO="$(go env GOHOSTARCH)/$(go env GOARCH)"
if [[ "$GOT_NODE" != "$NODE_ARCH" || "$GOT_RUST" != "$TRIPLE" || "$GOT_GO" != "$GO_ARCH/$GO_ARCH" ]]; then
  echo "$RELEASE_PLATFORM builds natively as $ARCH, but Node is $GOT_NODE, rustc's host is $GOT_RUST and Go is $GOT_GO: the request's kits must be the $ARCH builds" >&2
  exit 1
fi
if [[ ! -d "$(rustc --print sysroot)/lib/rustlib/$TRIPLE/lib" ]]; then
  echo "Rust has no std for $TRIPLE" >&2
  exit 1
fi

# -- The complete runtime, then the gate before the app is built --
desktop/scripts/build-complete-runtime.sh "$NATIVE_PLATFORM" "$WORK/scarlett-runtime"
npm --prefix desktop ci --ignore-scripts
# generate_context! embeds the frontend: cargo needs desktop/dist.
npm --prefix desktop run build

TRACKED_CHANGES="$(git status --porcelain --untracked-files=no)"
if [[ -n "$TRACKED_CHANGES" ]]; then
  echo 'Tracked files changed before the gate: it runs on the checked-out head only' >&2
  exit 1
fi
cargo check --locked --manifest-path desktop/src-tauri/Cargo.toml
cargo test --locked --manifest-path desktop/src-tauri/Cargo.toml -- --test-threads=4

(
  cd desktop
  npm run tauri build -- --bundles app --no-sign --config src-tauri/tauri.complete.generated.json --target "$TRIPLE"
)
APP="desktop/src-tauri/target/$TRIPLE/release/bundle/macos/Scarlett Node.app"
if [[ ! -d "$APP" || -L "$APP" ]]; then
  echo "tauri build made no $APP" >&2
  exit 1
fi

# -- What root collects: fresh copies, nothing else --
UNSIGNED_DIR="$OUTPUT_DIR/unsigned-$RELEASE_PLATFORM"
HEADLESS_DIR="$OUTPUT_DIR/headless-$RELEASE_PLATFORM"
mkdir -p "$UNSIGNED_DIR" "$HEADLESS_DIR"
ditto --norsrc --noextattr "$APP" "$UNSIGNED_DIR/Scarlett Node.app"

scripts/package.sh "$RELEASE_VERSION" "$HEADLESS_DIR"
scripts/test-install.sh "$HEADLESS_DIR"

BUNDLE="scarlett-node-$RELEASE_VERSION-$RELEASE_PLATFORM.tar.gz"
if [[ "$(ls -A "$OUTPUT_DIR" | LC_ALL=C sort | tr '\n' ' ')" != "headless-$RELEASE_PLATFORM unsigned-$RELEASE_PLATFORM " ||
      "$(ls -A "$HEADLESS_DIR" | LC_ALL=C sort | tr '\n' ' ')" != "$BUNDLE $BUNDLE.sha256 " ||
      "$(ls -A "$UNSIGNED_DIR" | tr '\n' ' ')" != "Scarlett Node.app " ]]; then
  echo "OUTPUT_DIR does not hold exactly unsigned-$RELEASE_PLATFORM/Scarlett Node.app and headless-$RELEASE_PLATFORM/$BUNDLE (.sha256)" >&2
  exit 1
fi

echo "Camp macOS release build ready in $OUTPUT_DIR: root signs it"
# The gate, last: root reads exactly these lines from its own build log.
printf 'camp-gate: desktop/src-tauri cargo-check passed %s\n' "$HEAD_SHA"
printf 'camp-gate: desktop/src-tauri cargo-test passed %s\n' "$HEAD_SHA"
printf 'camp-gate: toolchain %s\n' "$TOOLCHAIN"
