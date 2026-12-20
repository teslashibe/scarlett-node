---
name: scarlett-node
description: Install, configure, pair, connect X and Reddit accounts, run and troubleshoot a Scarlett Node on macOS, Windows or Ubuntu 24.04 Linux. Use when setting up a desktop or headless Scarlett Node, adding or reconnecting X or Reddit sessions, configuring egress proxies or the hidden web browser tier, enabling systemd or signed updates, or checking node readiness and diagnostics.
---

# Scarlett Node

Scarlett Node is the outbound-only supplier client for the Scarlett network. It polls `https://network.scarlett.ai`, proves public reads and web fetches through `verifier.scarlett.ai:7047`, opens no inbound port, holds no wallet key and earns points for verified paid work.

A node in `services` mode serves any combination of three services:

| Service | Work | Accounts per node | Concurrency setting |
|---|---|---|---|
| `web` | Public `https` pages over keyed relay, plus a hidden sandboxed browser for bot-protected pages | None | `SCARLETT_WEB_CONCURRENCY` (`auto` for 2 to 16, or 1 to 32; default 4) |
| `x_read` | Public X searches, profiles, posts and threads (`MPC-TLS` or keyed relay) | Up to 32 X sessions | `SCARLETT_X_CONCURRENCY` (1 to 32; default 1 headless, 2 desktop) |
| `reddit_read` | Public Reddit searches, subreddit listings, post info and comment trees (`MPC-TLS` or keyed relay) | Up to 32 Reddit sessions | `SCARLETT_REDDIT_CONCURRENCY` (1 to 32; default 1 headless, 2 desktop) |

## Security rules

Follow these rules on every host:

1. Never put pairing codes, cookies, OAuth tokens, passwords or proxy URLs in command arguments, shell history, logs or chat output.
2. Run `umask 077` before creating `~/.config/scarlett-node`, `node.env`, session files or proxy files. Keep files at mode `0600` inside `0700` directories.
3. Supply pairing codes and credential JSON over protected stdin or the interactive hidden terminal prompt.
4. Always set `SCARLETT_COORDINATOR=https://network.scarlett.ai`, `SCARLETT_VERIFIER=verifier.scarlett.ai:7047`, `SCARLETT_PROFILE=standard` and `SCARLETT_EXECUTOR=services` for production. Never leave the example file's `verifier.example.invalid:7047` placeholder in place.
5. Never disable Chrome's sandbox on Linux. Either grant `userns` with an AppArmor profile for the node's downloaded Chrome for Testing binary or set `SCARLETT_WEB_BROWSER=off`.

## Pick desktop or headless

| Host | Recommended install | State directory |
|---|---|---|
| macOS (`arm64`, `amd64`) or Windows (`amd64`) workstation | Desktop app (`.dmg` or `.exe`), menu-bar or tray supervisor | `~/Library/Application Support/ai.scarlett.node` (macOS), `%APPDATA%\ai.scarlett.node` (Windows) |
| Ubuntu 24.04 Linux (`amd64`) server or terminal-managed macOS (`arm64`, `amd64`) | Headless bundle (`scarlett-node-<version>-<platform>.tar.gz`) + `install.sh` | `~/.local/state/scarlett-node` (or `SCARLETT_STATE_DIR`) |

## Operator prerequisites before pairing

Ask the operator to finish these steps in `https://scarlett.ai/console/nodes/add` before requesting a pairing code:

1. Sign in with email and the 6-digit verification code.
2. Redeem a Season 1 supplier invite code if the account is not yet an admitted supplier.
3. Bind a Solana wallet by signing a one-time message (no transaction, no fee, no wallet key on the node).
4. Wait until the node is installed and configured before clicking **Ready to pair**. Pairing codes work once and expire after 10 minutes.

## Install and configure a headless node

### 1. Download, verify and install the signed bundle

Read the current version, URL and SHA-256 from `https://network.scarlett.ai/downloads/manifest.json` and verify the archive before extracting:

```bash
set -euo pipefail
PLATFORM="linux-amd64"   # linux-amd64, darwin-arm64 or darwin-amd64
WORKDIR="$(mktemp -d)"
cd "$WORKDIR"
MANIFEST="$(curl -fsSL https://network.scarlett.ai/downloads/manifest.json)"
VERSION="$(printf '%s' "$MANIFEST" | python3 -c 'import json,sys; print(json.load(sys.stdin)["version"])')"
URL="$(printf '%s' "$MANIFEST" | python3 -c 'import json,sys; m=json.load(sys.stdin); print(next(a["url"] for a in m["artifacts"] if a["id"]=="headless-'$PLATFORM'"))')"
SHA="$(printf '%s' "$MANIFEST" | python3 -c 'import json,sys; m=json.load(sys.stdin); print(next(a["sha256"] for a in m["artifacts"] if a["id"]=="headless-'$PLATFORM'"))')"
BUNDLE="scarlett-node-${VERSION}-${PLATFORM}"
curl -fsSLO "$URL"
printf '%s  %s.tar.gz\n' "$SHA" "$BUNDLE" | shasum -a 256 -c -
tar -xzf "$BUNDLE.tar.gz"
cd "$BUNDLE"
./install.sh
```

`install.sh` installs under `~/.local/lib/scarlett-node/versions/`, updates `current` atomically and links `scarlett-node` and `scarlett-prover` into `~/.local/bin/`. Ensure `$HOME/.local/bin` is on `PATH`.

### 2. Write `~/.config/scarlett-node/node.env`

Choose only the services the host will run (`web` needs no accounts; `x_read` and `reddit_read` take jobs once accounts are registered):

```bash
umask 077
mkdir -p "$HOME/.config/scarlett-node"
cat > "$HOME/.config/scarlett-node/node.env" <<'EOF'
SCARLETT_COORDINATOR=https://network.scarlett.ai
SCARLETT_VERIFIER=verifier.scarlett.ai:7047
SCARLETT_PROFILE=standard
SCARLETT_EXECUTOR=services
SCARLETT_SERVICES=x_read,reddit_read,web
SCARLETT_X_CONCURRENCY=4
SCARLETT_REDDIT_CONCURRENCY=4
SCARLETT_WEB_CONCURRENCY=auto
EOF
chmod 600 "$HOME/.config/scarlett-node/node.env"
```

Optional settings in `node.env`:

- Cloud server running `web`: set `SCARLETT_WEB_EGRESS_PROXY=http://user:pass@host:port` (non-intercepting HTTP `CONNECT` proxy).
- Proxy routing for X or Reddit: set `SCARLETT_X_EGRESS_PROXY` or `SCARLETT_REDDIT_EGRESS_PROXY` to `(http|socks5)://[user:pass@]host:port`. Global or country-specific Webshare sticky blocks (`socks5://user-1:pass@p.webshare.io:1080`, `socks5://user-us-994516:pass@p.webshare.io:1080`) map `x01` to `x100` and `r01` to `r100` to consecutive sticky sessions automatically, and Webshare `-rotate` usernames on `p.webshare.io` are automatically pinned to deterministic per-account sticky sessions (`-1` to `-100`) so X accounts never rotate IPs mid-session. A saved Reddit session's own `proxy` field takes precedence; X sessions never persist or dial `session.Proxy`.
- X account warm-up: newly connected X accounts run a 4-stage warm-up ramp (`0–4h` cool-off, `4h–72h` profiles/posts/threads only at `4/hr` & `20/day`, `72h–7d` graduated search at `3` searches/hr & `60/day`, `7d+` seasoned at `30/hr` & `240/day`). Pass `--aged` on `accounts add|connect|import-x` (or check **Pre-aged X account** in the desktop app) for already-aged accounts.
- MPC-TLS only for X and Reddit: set `SCARLETT_X_RELAY=0` (raises upload per read from tens of kilobytes to ~60 MB).
- Relay-only web without the hidden browser: set `SCARLETT_WEB_BROWSER=off`.

### 3. Check the hidden web browser runtime

When `web` is enabled with the browser tier on (default on macOS and Linux, requires at least 8 GiB RAM and 1.5 GiB free disk):

```bash
export PATH="$HOME/.local/bin:$PATH"
scarlett-node web-runtime check --with-browser
```

Expect `{"webRuntime":"passed"}`. On Ubuntu 24.04:

- `deps_missing`: install `google-chrome-stable` so Chrome's shared libraries are present.
- `sandbox_unavailable`: Ubuntu blocks unprivileged user namespaces by default. Add an AppArmor profile granting `userns` to `<state>/web-browser-bin/*/chrome-linux64/chrome` and reload AppArmor, or set `SCARLETT_WEB_BROWSER=off`.

## Install and configure the desktop app

1. Download the signed installer (`desktop-darwin-arm64`, `desktop-darwin-amd64` or `desktop-windows-amd64`) from `https://scarlett.ai/console/nodes/add` or `https://network.scarlett.ai/downloads/manifest.json` and check its SHA-256.
2. On macOS, drag **Scarlett Node** to `/Applications`, open it once, then approve it in **System Settings -> Privacy & Security -> Open Anyway** after checking the certificate fingerprint. Never strip quarantine attributes or disable Gatekeeper.
3. On Windows, run the per-user installer; in SmartScreen choose **More info -> Run anyway** after checking the publisher fingerprint. To enable the hidden web browser on Windows, run `setx SCARLETT_WEB_BROWSER on` and reopen the app.
4. In **Device settings**, set **Maximum simultaneous X and Reddit jobs** (1 to 32, default 2) to match your connected accounts, confirm **Serve web pages** is on if desired, and save preferences. Changes apply on the next Stop and Start.
5. For egress proxies on desktop, write the proxy URL alone into a `0600` file named `web-egress-proxy`, `x-egress-proxy` or `reddit-egress-proxy` inside the desktop node state directory.

## Connect X and Reddit accounts

Load `node.env` first on a headless node (`set -a; . "$HOME/.config/scarlett-node/node.env"; set +a`). Each X or Reddit identity runs at most one job at a time, and duplicate identities on the same node are rejected.

### X accounts (`x_read`)

- Interactive browser login (requires Google Chrome at its standard system path):
  ```bash
  scarlett-node accounts login-x x01 1
  ```
- Import from a closed local browser profile:
  ```bash
  scarlett-node accounts browser-profiles
  scarlett-node accounts import-x PROFILE_ID x01 1
  ```
- Connect from saved cookies over protected stdin (`{"auth_token":"...","ct0":"..."}`):
  ```bash
  scarlett-node accounts connect x_read x01 1 < /secure/path/x01-cookies.json
  ```

### Reddit accounts (`reddit_read`)

Reddit sessions use `{"username":"...","token":"...","cookies":{...},"proxy":"..."}`. When `token` equals `cookies.token_v2`, both `reddit_session` and `csrf_token` must be present in `cookies`. The node verifies `/api/v1/me` through the session's sticky proxy before saving:

```bash
scarlett-node accounts connect reddit_read r01 1 < /secure/path/r01-session.json
# or reference an existing 0600 file in place:
scarlett-node accounts add reddit_read r01 /absolute/private/r01-session.json 1
```

In the desktop app, open **Connect a Reddit session**, enter a local ID such as `r01`, paste the session JSON and click **Connect Reddit**.

Confirm registered accounts with:

```bash
scarlett-node accounts list
```

Raise `SCARLETT_X_CONCURRENCY` and `SCARLETT_REDDIT_CONCURRENCY` in `node.env` (or **Maximum simultaneous X and Reddit jobs** in desktop Device settings) up to your ready account count (maximum 32).

## Pair, start and enable updates

### Pair once

With `node.env` exported (and the same `SCARLETT_STATE_DIR` that `run` will use), redeem the 10-minute code from `https://scarlett.ai/console/nodes/add`:

```bash
export PATH="$HOME/.local/bin:$PATH"
set -a
. "$HOME/.config/scarlett-node/node.env"
set +a
scarlett-node pair    # paste the one-time code at the hidden prompt
```

Pairing writes `<state>/identity.json` (`0600`) and refuses to overwrite an existing paired directory. If a pairing request times out, check the console before generating a new code.

### Run and persist

- **Linux (`systemd --user`):**
  ```bash
  mkdir -p "$HOME/.config/systemd/user"
  cp "$HOME/.local/lib/scarlett-node/current/scarlett-node.service" "$HOME/.config/systemd/user/"
  cp "$HOME/.local/lib/scarlett-node/current/scarlett-node-update.service" "$HOME/.local/lib/scarlett-node/current/scarlett-node-update.timer" "$HOME/.config/systemd/user/"
  systemctl --user daemon-reload
  systemctl --user enable --now scarlett-node scarlett-node-update.timer
  ```
  Add `SCARLETT_AUTO_UPDATE=install` to `node.env` so the hourly timer drains accepted work, verifies minisign and SHA-256 signatures, upgrades atomically and rolls back if the new release fails health checks.
- **macOS headless:** run `scarlett-node run` under your own process supervisor or terminal session (never `scarlett-node desktop run`, which exits when its parent owner pipe closes). Update in place with `scarlett-node update check` and `scarlett-node update apply`.
- **Desktop app:** paste the code into **Pair with Scarlett**, click **Pair node**, then **Start node**. Choose automatic updates in **Device settings -> Updates**.

## Verify readiness and troubleshoot

Check the running node locally:

```bash
scarlett-node status
scarlett-node accounts list
scarlett-node diagnostics
```

What to confirm in `scarlett-node status`:

- `state` is `"running"` and `last_heartbeat_ok_at` is within the last 30 seconds.
- `dispatch_health.missed_streak` is `0` and `suspect_until` is `null`.
- `relay_halted` is `false` and `journal_full` is `false`.
- Enabled `services` entries move from `configured` to `ready` with expected `capacity` and `proof_modes` (`["mpc","relay"]` by default).

Common fixes:

- `auth_required` on an account: replace the expired session without restarting the node using `scarlett-node accounts reconnect x_read <id>`, `scarlett-node accounts reimport-x <profile_id> <id>` or `scarlett-node accounts reconnect reddit_read <id>` (must match the same Reddit account).
- `web_proxy_failed`: check the HTTP `CONNECT` proxy credentials and reachability; the node rests `web` for 60 seconds after a proxy failure.
- `update_required` (`426`): run `scarlett-node update apply` or update in the desktop app; nodes below the coordinator's minimum `node-v2` release receive no new offers.
- `relay_halted`: means the verifier failed to open a sealed request matching what the node authorized. Inspect logs and verifier status first, then run `scarlett-node relay-resume` (or **Resume relay** in desktop).
- Safe maintenance or account file deletion: run `scarlett-node drain`, wait until `scarlett-node status` reports `in_flight` `0`, perform the change, then run `scarlett-node resume`.

Docs: https://docs.scarlett.ai/nodes/
