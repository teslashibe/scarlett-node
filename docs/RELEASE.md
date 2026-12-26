# Releasing Scarlett Node

One release ships the three desktop installers, the three headless bundles, the
updater signatures and one changelog entry. Publishing it starts automatic
installs on nodes that opted in.

A release is one pull request: bump the version, merge it, and Camp's desktop
release lane (k8s-control#4706) ships it. Nothing is dispatched by hand and no
GitHub Actions workflow runs.

## 1. Version bump pull request

1. Set the version in every file `release-manifest.py check-version` reads:
   `desktop/src-tauri/tauri.conf.json`, `desktop/package.json`,
   `desktop/package-lock.json` (twice), `desktop/src-tauri/Cargo.toml`,
   `desktop/src-tauri/Cargo.lock` and `NodeRelease` in
   `internal/coordinator/release.go`. Then set the same version in
   `desktop/scripts/camp-release.json`, the lane's release contract:
   `{"contract": 1, "version": "<version>"}`, exactly those two keys.
2. Write `release-notes/<version>.json` (rules in `release-notes/README.md`):
   a title, one to three highlights written for operators, and the planned date.
   This one file becomes the app's "Updated to" banner, the update notice's
   "What's new", the public changelog entry and the GitHub release body.
3. Compatibility rule: a release must keep every local file readable by the
   previous release, because a node's updater starts the previous release again
   when the new one fails to start there. That includes `preferences.json` and
   its extensions, the attempt journal, `status.json` and `update-state.json`.
   `update-state.json` is also read by the previous release's guard during an
   update: add fields only together with a reader that ignores them in the
   release before.
4. Run `python3 desktop/scripts/release-manifest.py check-version <version>` and
   the usual test suites, then merge.

## 2. The lane

After every merge to `main` the release helper reads
`desktop/scripts/camp-release.json` at the merge commit. A tree without it, or
whose version differs from `tauri.conf.json`'s, is refused. A version that is
not above the last one the lane released is skipped, so ordinary merges stay
green. A new version runs, at that commit:

- **macOS** (camp-mac-1, once per platform, darwin-amd64 natively under
  Rosetta): `desktop/scripts/camp-mac-release.sh` builds only. It runs the
  release gate first (`cargo check --locked` and
  `cargo test --locked -- --test-threads=4` for `desktop/src-tauri`), then
  builds the unsigned app and the headless bundle and tests its install. It
  ends with three `camp-gate:` lines (both cargo steps passed at the commit, and
  the exact `rustc --version`). Root on the Mac signs the app and the DMG with
  the pinned identity and records every file and the gate.
- **Windows** (a throwaway Windows guest on camp-ci-1):
  `desktop/scripts/camp-windows-release.ps1` in lane mode builds the app, and
  camp-win-sign signs each file on the host through the guest's
  camp-sign-client.mjs. Tauri packages NSIS with that client as its
  signCommand. Then the signed installer's installed UI acceptance
  (`check-windows-install.ps1`) runs in the desktop session of the image's
  autologon user, a local non-admin account, through the guest's
  camp-accept-client.mjs. The build itself runs as SYSTEM with no desktop.
  `check-windows-signatures.ps1` checks the installed folder, and only that run
  writes `Scarlett-Node-<version>-windows-amd64.evidence.json`, the evidence
  `release-manifest.py` requires (installed from this installer; lifecycle,
  preferences and browser import accepted). Without it the release stops before
  any updater signature.
- **Linux** (a check pod): `desktop/scripts/camp-linux-release.sh` builds and
  tests `scarlett-node-<version>-linux-amd64.tar.gz` and its `.sha256`.

The helper then checks each platform's signatures against the pinned
certificates and em's cargo gate, and has camp-release-signer sign all six files
for the updater with the primary key pinned in `desktop/signing/identities.json`
(`desktop/scripts/signing_identities.py set-updater-keys` pins the public keys).
`desktop/scripts/camp-linux-assemble.sh` assembles `release/` (the six files,
`manifest.json`, `provenance.json`, `changelog.json`), `SHA256SUMS` and
`evidence/release-notes.md` from those bytes and signatures, with provenance
`camp://capybara-delivery/<run>`. The helper checks that against the signed
set, publishes the GitHub release `v<version>` with
`evidence/release-notes.md` as its notes, writes the download host's immutable
`/downloads/v<version>/`, selects its `manifest.json` and `changelog.json`, and
reads them back.

No build holds a key: the Mac signing identity stays with root on camp-mac-1,
the Windows one with camp-win-sign, and the updater keys with
camp-release-signer. Each script refuses to start when a signing variable is in
its environment.

## 3. When a release fails

The lane stops at the step that failed, keeps its evidence, and publishes
nothing. Recovery is forward only:

- Before the updater signatures exist, fix the cause in a pull request and
  merge it. The same version runs again at the new merge commit.
- camp-release-signer signs one set per version. Once a version's set exists it
  ships only from that commit, so a fix that needs other code ships as the next
  version: bump it and merge.

Nothing on the download host is selected again or taken back.

## 4. Check and watch

- `https://network.scarlett.ai/downloads/manifest.json` and
  `/downloads/changelog.json` name the new version;
  `https://network.scarlett.ai/changelog/#v<version>` shows its entry.
- The API now offers new jobs to this release and the one before it; nodes two
  releases behind see "Update required" and install at once in automatic mode.
- Optional updates spread over four hours. Watch
  `scarlett_network_nodes_by_version` through that window, starting with the
  canary nodes. A problem found there ships as the next version.
