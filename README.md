<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <img src="docs/assets/logo-light.svg" width="96" alt="Scarlett Node">
  </picture>
</p>

<h1 align="center">Scarlett Node</h1>

<p align="center">
  A program you run at home, as a desktop app or a headless binary, that earns points on the Scarlett network<br>
  by proving with TLS proofs that an X read, a Reddit read, a Codex run or a public web page came straight from its source, unaltered.
</p>

<p align="center">
  <a href="https://github.com/teslashibe/scarlett-node/actions/workflows/ci.yml"><img src="https://github.com/teslashibe/scarlett-node/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/teslashibe/scarlett-node/releases"><img src="https://img.shields.io/github/v/release/teslashibe/scarlett-node" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white" alt="Go 1.26">
  <img src="https://img.shields.io/badge/Rust-1.95-DEA584?logo=rust&logoColor=white" alt="Rust 1.95">
  <img src="https://img.shields.io/badge/platforms-macOS%20%7C%20Windows%20%7C%20Linux-555" alt="macOS, Windows, Linux">
</p>

<p align="center">
  <b><a href="docs/REFERENCE.md">Full technical reference</a></b> ·
  <a href="https://docs.scarlett.ai/nodes/">Operator docs</a> ·
  <a href="packaging/INSTALL.md">Install</a> ·
  <a href="desktop/README.md">Desktop app</a> ·
  <a href=".agents/skills/scarlett-node/SKILL.md">Setup skill</a> ·
  <a href="api/node-v1.openapi.yaml">Wire API</a> ·
  <a href="api/x-request-catalog.json">X catalog</a> ·
  <a href="api/reddit-request-catalog.json">Reddit catalog</a>
</p>

---

## What it is

Scarlett Node is the supplier client for the Scarlett network. You run it on a machine you own, with your own Codex login or X session, and it takes jobs from the network's coordinator: run one Codex request, fetch one public X read (a search, a profile, a post, a thread), or fetch one public web page. Instead of handing back a result and asking to be believed, the node produces a [TLSNotary](https://tlsnotary.org) proof that the bytes came from `chatgpt.com` or `x.com` in answer to exactly the request the job pinned, or, for a web page, lets the operator's verifier fetch the page itself through the node's connection. The coordinator reads the result from the verifier, not from the node.

Web pages need no account. They are fetched from the node's own address, so a site sees a home connection (or the residential proxy a cloud node is configured with). Pages behind bot protection can be rendered in a hidden, sandboxed browser that the node downloads and verifies itself; the node then re-fetches the page through the verified relay with the browser's anti-bot clearance cookies, so the buyer gets a TLS-verified copy whenever the site allows it.

The node is outbound-only. It polls the coordinator over HTTPS, opens no inbound port and holds no wallet key. The heartbeat is a long poll: each one asks the coordinator to hold it for up to 20 seconds and is answered the moment jobs for this node are funded, up to eight in one answer, so new work reaches an idle node in about one round trip; the node heartbeats again immediately after any answer and pauses only after a failed heartbeat (from one second, doubling to fifteen, with jitter) or when the coordinator asks with `Retry-After`. Each heartbeat acknowledges the offers the node received, so the coordinator sends a lost answer's offers again, and the node rejects at once any offer it will not take instead of letting it expire. While a heartbeat is held, a change in what the node can take, such as a job finishing, is posted to the coordinator without ending the hold. Stopping or pausing the node, an update and a computer going to sleep say goodbye first, so the coordinator moves jobs the node has not accepted to other nodes at once. The coordinator connection uses HTTP/2 health pings, and after a sleep the node reconnects at once. Provider credentials stay in private files on your machine and reach the Rust proof helper over stdin, never as command arguments or coordinator fields. Only the values of your login token or session cookies are hidden inside the proof; the request and the whole response are revealed to the verifier.

Suppliers earn points only. The production coordinator at `https://network.scarlett.ai` implements [`api/node-v1.openapi.yaml`](api/node-v1.openapi.yaml); which services it dispatches and scores is set there and published in the [network rules](https://network.scarlett.ai/rules/). Provider subscription terms, and permission to relay paid inference, are separate from this code and must be checked before serving real jobs. Everything below is a summary; the dense, authoritative version is [`docs/REFERENCE.md`](docs/REFERENCE.md), and the operator guide (install, pairing, every setting, readiness and failure codes, web scraping, verification) is at [network.scarlett.ai/docs](https://network.scarlett.ai/docs/).

## How it works

```mermaid
flowchart LR
    C["Coordinator"]
    N["Scarlett Node<br/>Go node + Rust prover"]
    B["Hidden browser<br/>web browser jobs only"]
    V["Verifier<br/>operator-run"]
    P["Provider or website<br/>chatgpt.com · x.com · public https"]

    C -- "lease: pinned request,<br/>one-use verifier token" --> N
    N -- "/proven" --> C
    N -- "TCP from the node's own address" --> P
    N <-- "MPC-TLS: TLS keys held jointly<br/>~60 MB upload per X read" --> V
    V -- "keyed relay: verifier is the TLS client,<br/>records pass through the node" --> N
    N <-- "browser jobs: render through<br/>the node's filtering egress proxy" --> B
    N -- "/browser-result: rendered copy,<br/>not TLS-verified" --> C
    V -- "verified response, model, usage, page" --> C
```

1. The node heartbeats to the coordinator and may receive leases, up to eight at once. A lease pins the exact request (a Codex `response.create` payload, an X GraphQL read with its operation, query ID, variables and features, or one canonical `https` URL) and carries a single-use verifier token.
2. The node opens the TCP connection to the provider or website from its own address and runs the request through the `scarlett-prover` helper with the verifier on the other side of a TLSNotary or keyed-relay session. For a web page the node first resolves the host and refuses private, local and reserved addresses.
3. The verifier checks the proven request against the job, records the full response, and the node posts `/proven`. The node never submits the answer itself.
4. The coordinator reads model, output and usage (Codex) or the verified response (X, web) from the verifier and settles separately. A stored proof is not a paid receipt.

A web job comes in two modes. A **relay** job is steps 1–4 with the verifier as the TLS client. When the coordinator sees bot protection on the verified response, or the buyer asks for it, it sends a **browser** job: the node renders the page in its hidden browser, uploads that rendered copy, and at the same time re-fetches the page through the verified relay, sending the browser's User-Agent and only its anti-bot clearance cookies. The coordinator serves the verified re-fetch when it is not blocked and carries the page's content, and otherwise the browser's copy, labelled as not TLS-verified.

For X there are two ways to run step 2. **MPC-TLS** is the standard TLSNotary mode: node and verifier hold the TLS keys jointly, so the verifier can neither read the hidden cookie values nor change what is sent. **Keyed relay** is a lighter mode in which the verifier is the TLS client and holds the session keys, while the node still owns the TCP connection and adds its hidden cookie bits to the one request record. Relay cuts a node's upload per read by roughly three orders of magnitude, and it is on by default; the trade is spelled out under [Security and trust model](#security-and-trust-model).

## Features

<table>
  <tr>
    <td width="33%" valign="top">
      <b>Proven, not asserted</b><br>
      Every Codex run and X read carries a TLSNotary proof that the response is exactly what the provider returned to exactly the request the job pinned.
    </td>
    <td width="33%" valign="top">
      <b>Credentials stay home</b><br>
      Codex logins and X sessions live in private local files, reach the prover over stdin, and are hidden inside the proof. Nothing is sent to the coordinator.
    </td>
    <td width="33%" valign="top">
      <b>Outbound only</b><br>
      HTTPS polling to the coordinator. No inbound port, no wallet key, and no gateway or verifier address ever comes from a job.
    </td>
  </tr>
  <tr>
    <td width="33%" valign="top">
      <b>Durable attempts</b><br>
      An exclusive journal commits each lease before the provider call and persists the result before submission. A crash or redelivery never reruns paid work.
    </td>
    <td width="33%" valign="top">
      <b>Multiple accounts</b><br>
      Up to 32 Codex, 32 X and 100 Reddit accounts per node, fair rotation, and per-account cooldowns that survive restart.
    </td>
    <td width="33%" valign="top">
      <b>Desktop or headless</b><br>
      A Tauri desktop app with a menu-bar/tray supervisor for macOS and Windows, or a single binary with a systemd user unit on Linux.
    </td>
  </tr>
  <tr>
    <td width="33%" valign="top">
      <b>Two X proof modes</b><br>
      MPC-TLS or keyed relay per job. Relay brings node upload per read from about 60 MB down to under 100 KB.
    </td>
    <td width="33%" valign="top">
      <b>Signed updates, never mid-job</b><br>
      Opt-in automatic updates: verify the signed release, let accepted jobs finish, swap, restart, roll back if the new version fails. Identity and journal are preserved.
    </td>
    <td width="33%" valign="top">
      <b>Pinned supply chain</b><br>
      Pinned x-go runtime snapshot, pinned tlsn fork, pinned open-agent-api release, and checksummed native bundles.
    </td>
  </tr>
  <tr>
    <td width="33%" valign="top">
      <b>Proven web pages</b><br>
      Any public https page, fetched from the node's own address while the verifier is the TLS client. The node never sees or alters the page. No account needed.
    </td>
    <td width="33%" valign="top">
      <b>Hidden browser for protected pages</b><br>
      A bundled Scrapling runtime drives the node's own verified Chrome for Testing: headless, sandboxed, a fresh profile per launch and a fresh context per job, never the operator's Chrome.
    </td>
    <td width="33%" valign="top">
      <b>Egress guard</b><br>
      Every web connection, relay or browser, may reach only public addresses, never the LAN, loopback or link-local ranges. <code>.local</code>, <code>.lan</code>, single-label and other reserved names are refused before any lookup.
    </td>
  </tr>
</table>

## Quick start

### Desktop

Desktop installers are published at [network.scarlett.ai/setup/install/](https://network.scarlett.ai/setup/install/) as each platform passes its release checks. They are signed with Scarlett's own pinned self-signed certificates, so they are not notarized by Apple and Windows shows an unknown publisher; see [release signing](desktop/README.md#release-signing). The Mac development app is unsigned and is not a community release. To run it from source you need Node 26, Rust 1.95 and the Tauri prerequisites; see [`desktop/README.md`](desktop/README.md#build).

The desktop app serves web pages by default from 0.1.14. **Serve web pages** in Device settings turns it off or on again; the choice is saved at once and a running node picks it up the next time you stop and start it, so accepted jobs finish first. The browser tier comes with it on macOS: on first start the node unpacks its runtime and downloads its browser in the background, and the heartbeat reports `browser_downloading` until it is ready. On Windows the browser tier is off by default in this release; `SCARLETT_WEB_BROWSER=on` in the app's environment turns it on (the app passes only `on` or `off` to the node, and only with web). From 0.1.15 the top of the app shows web tiles under the X ones: whether web pages are on, free web slots, recent pages served and the hidden browser's state.

### Headless

Bundles ship the Go node, the pinned Rust proof helper, the Codex templates and a Linux user-service template. Supported targets are Linux amd64 on Ubuntu 24.04, macOS arm64 and macOS amd64. Full steps, including upgrade and rollback, are in [`packaging/INSTALL.md`](packaging/INSTALL.md). `scarlett-node update check` and `scarlett-node update apply` install signed releases in place; the optional `scarlett-node-update.timer` with `SCARLETT_AUTO_UPDATE=install` does it automatically. Release notes for every version are at <https://network.scarlett.ai/changelog/>.

1. Download the bundle for your platform and its checksum from the reviewed repository release or CI artifact, then verify it.

   ```sh
   sha256sum -c BUNDLE.tar.gz.sha256        # Linux
   shasum -a 256 -c BUNDLE.tar.gz.sha256    # macOS
   ```

2. Extract the archive, enter its directory and install. This places a version under `~/.local/lib/scarlett-node/versions/` and links both executables from `~/.local/bin/`.

   ```sh
   ./install.sh
   ```

3. Copy [`node.env.example`](packaging/node.env.example) to `~/.config/scarlett-node/node.env`, keep it at mode 0600, and set your services, absolute credential paths, and coordinator and verifier addresses. A web-only node needs no credential path; a web node on a cloud server should also set a residential proxy:

   ```sh
   SCARLETT_EXECUTOR=services
   SCARLETT_SERVICES=web
   SCARLETT_WEB_EGRESS_PROXY=http://user:pass@residential-proxy.example:8080
   ```

   `scarlett-node web-runtime check` verifies the bundled web runtime without running the node.

4. Export those settings in a shell, pair once with a one-time code from the coordinator, then run.

   ```sh
   scarlett-node pair    # hidden prompt; keep the code out of arguments and history
   scarlett-node run
   ```

5. On Linux, run it as a user service instead of in the foreground.

   ```sh
   systemctl --user daemon-reload
   systemctl --user enable --now scarlett-node
   ```

### From source

```sh
go build -o scarlett-node .
cargo build --release --manifest-path prover/Cargo.toml
```

## Services

Set `SCARLETT_EXECUTOR=services` and choose one or more of `codex`, `x_read`, `reddit_read` and `web` in `SCARLETT_SERVICES` (for example `codex,x_read,web`). This is the only mode that uses proven execution for every service.

### Codex

The lease carries the exact Codex `response.create` payload. The node runs `scarlett-prover prove` against the verifier, hides only its Codex login token, proves the transcript came from `chatgpt.com`, and posts `/proven`. Nodes advertise the reviewed base-model catalog in [`internal/config/codex-model-catalog.json`](internal/config/codex-model-catalog.json). Proven execution accepts exact base IDs with low reasoning and the default service tier; tools, instruction overrides, reasoning or service-tier changes and retained responses are rejected. Claude execution is unavailable in this binary.

### X reads

The node serves four public reads, the ones published in [`api/x-request-catalog.json`](api/x-request-catalog.json):

| Read | Operation | Scope |
| --- | --- | --- |
| Search | `SearchTimeline` | Latest, 1–20 items, 1–10 exact pages following the previous verified cursor (nodes before 0.1.16 take at most 3) |
| Profile | `UserByScreenName` | One profile by handle |
| Post | `TweetResultByRestId` | One post by ID |
| Thread | `TweetDetail` | One thread response, not a guarantee of the whole conversation |

The coordinator constructs the request; buyers cannot supply URLs, query IDs, feature flags, extra variables or an initial cursor. Only the values of the `auth_token`, `ct0` and `kdt` cookies and of `X-Csrf-Token` are hidden. Writes, other `x.com/i/api/` requests, other hosts and hidden response bytes are refused. Results are what X showed the node's account at that moment; the proof does not show that X returned everything that exists.

Set `SCARLETT_X_EGRESS_PROXY=(http|socks5)://[user:pass@]host:port` to route X browser logins, session validation, bootstrap requests and both proof modes through a non-intercepting proxy. Use a residential endpoint when X should not see this machine's address. X and web proxies are independent, so each service can use a different provider, endpoint, region or rotation behavior. For a desktop-launched node, save the X URL alone in the private 0600 file `x-egress-proxy` inside the node state directory. The proxy sees only the tunnel to `x.com:443`; its address and credentials never enter jobs, proofs, logs or heartbeats.

The **Proxies** screen sets Web pages, X and Reddit independently. Each source supports Webshare, Decodo or both. For a headless node, set the primary environment variable and optionally the other provider in `SCARLETT_WEB_EGRESS_PROXY_SECOND`, `SCARLETT_X_EGRESS_PROXY_SECOND` or `SCARLETT_REDDIT_EGRESS_PROXY_SECOND`. When set, the environment pair replaces the local settings for that source. Desktop settings keep the first URL in the existing private file and bind the other to it in a private `.second` file. Use the app to change the pair together.

With both providers, odd numbered accounts use the first and even numbered accounts use the second. Other IDs use a stable hash. Existing Reddit account overrides win. Use `gate.decodo.com:7000` with a Decodo base username starting with `user-` and a password. For X and Reddit the node adds a stable session ID per source and account. A provider can still expire a session or change its exit address.

For Webshare sticky sessions, set the first endpoint from a global or country-specific block (for example `socks5://user-1:password@p.webshare.io:1080` or `socks5://user-us-994516:password@p.webshare.io:1080`). The node assigns `x01` through `x100` to consecutive endpoints and other local IDs by a stable hash, so each X account keeps one sticky IP across login, validation and proofs. If a Webshare `-rotate` username is configured on `p.webshare.io` (`http` or `socks5`), the node automatically rewrites `-rotate` to a deterministic per-account sticky session (`-1` through `-100`) so X accounts never rotate IPs mid-session.

Newly connected X accounts follow a 4-stage warm-up ramp stored in private `x-warmup.json` (keyed by numeric X identity): Stage 0 cool-off (`0` to `4h`, zero reads or background polls), Stage 1 light reads (`4h` to `72h`, `profile`/`post`/`thread` only, `4/hr` and `20/day`, `8s` minimum gap), Stage 2 graduated search (`72h` to `7d`, `3` searches/hr, `10/hr` and `60/day`, `4s` minimum gap; a single search gate or 2 search 404s demotes back to Stage 1 for `48h`), and Stage 3 seasoned (`7d+`, `30/hr` and `240/day`, `2.5s` minimum gap; search gate rests search `24h` across restarts). Pass `--aged` on CLI (`accounts add|connect|import-x ... --aged`) or check **Pre-aged X account** in the desktop app when connecting a seasoned account.

Reddit account sessions use the same sticky routing through `SCARLETT_REDDIT_EGRESS_PROXY` or the private state file `reddit-egress-proxy`. The Reddit Webshare block starts at 994526, immediately after the first ten X endpoints: `r01` selects 994526, `r02` selects 994527 and `r100` selects 994625; other local IDs use a stable hash. A saved Reddit session's own `proxy` takes precedence and is preserved across verification and reconnect.

### X proof modes

| | MPC-TLS | Keyed relay |
| --- | --- | --- |
| Helper | `scarlett-prover prove-x` | `scarlett-prover relay-x` |
| Who holds the TLS keys | Node and verifier jointly | The verifier only |
| Verifier can learn hidden values | No | Yes, if dishonest or compromised (see below) |
| Verifier decides what is sent | No | Yes, one request per session |
| Node upload per read | 60–62 MB measured | 68–89 KB measured, growing with the response |
| Reads allowed | Typed jobs use the four catalog reads; the transport allows 14 | Only the four catalog reads; the verifier refuses others |
| Default | Always served | On; `SCARLETT_X_RELAY=0` turns it off |

### Reddit reads

The node serves five public Reddit reads, published in [`api/reddit-request-catalog.json`](api/reddit-request-catalog.json):

| Read | Operation | Scope |
| --- | --- | --- |
| Search | `search` | Global search, 1 to 100 posts per page, 1 to 10 cursor-chained pages |
| Subreddit search | `subreddit_search` | Subreddit search, 1 to 100 posts per page, 1 to 10 cursor-chained pages |
| Subreddit listing | `subreddit_listing` | `hot`, `new`, `top` or `rising`, 1 to 100 posts per page, 1 to 10 cursor-chained pages |
| Post | `post_info` | One post by `t3_` ID |
| Comments | `post_comments` | One post's comment tree (`comment_limit` up to 500, `comment_depth` up to 10) |

Each exchange pins an exact `GET` to `www.reddit.com` or `oauth.reddit.com`, proven by MPC-TLS (`scarlett-prover prove-reddit`) or keyed relay (`scarlett-prover relay-reddit`, policy `reddit-relay-v1`, controlled by `SCARLETT_X_RELAY`). Only the OAuth `Authorization` bearer value and the `token_v2`, `reddit_session`, `csrf_token`, `loid`, `session` and `session_tracker` cookie values are hidden. When Reddit challenges a JSON endpoint, the worker falls back to the derived public HTML target allowed by the verifier plan, deduplicating rotated session cookies across cursor-chained pages and retrying transient proxy 502s without spending verifier attempts.

### Web pages

A `web` job fetches one public `https` page from the node's own connection, so the site sees the node's IP (a home connection, or a residential proxy in front of a server). It needs no account. The verifier is the TLS client through the node's TCP connection (`scarlett-prover relay-web`, keyed relay with nothing hidden), so the node never sees the page and cannot alter it; buyers receive a Scarlett-signed attestation of what the verifier received. It is not a zero-knowledge proof.

- One `GET` per job, with fixed browser-like headers. Redirects are followed up to five times, each hop a new relay session that the verifier authorizes only for the `https` `Location` of the previous verified redirect.
- TLS 1.3 with AES-128-GCM and HTTP/1.1 only. Sites that offer only TLS 1.2 fail. No JavaScript runs.
- Before every hop the node resolves the host itself and refuses the hop if any address is loopback, private, link-local, CGNAT, multicast, reserved, documentation, ULA, 6to4, Teredo, an IPv4-mapped or NAT64 address that carries one of those, or an address on one of the node's own interfaces. Direct connections and custom proxies use the checked target IP. For Webshare and Decodo the node checks the gateway too and dials its pinned public IP, as described below. `x.com`, `twitter.com` and reserved names such as `.local` are refused before any lookup.
- `SCARLETT_WEB_CONCURRENCY` (1–32, default 4) bounds simultaneous pages. In the desktop app, this is **Device settings → Web pages at once** (Auto passes `auto`, or a fixed 2–16). `SCARLETT_WEB_EGRESS_PROXY=http://[user:pass@]host:port` sends every web connection through a local HTTP `CONNECT` proxy, such as a residential proxy for a cloud server. A desktop-launched node reads the same URL from the private 0600 file `web-egress-proxy` in its state directory. The proxy must tunnel without intercepting (TLS runs end to end with the verifier). The coordinator never receives proxy settings. The heartbeat says only `egress: proxy`.
- **Webshare and Decodo**. Choose one or both HTTP proxy URLs with a port. With both, a stable hash of the registrable domain selects one provider per site. The exact gateways `p.webshare.io` and `gate.decodo.com` receive the site hostname and port for each CONNECT, including redirects, browser resources and the verified re-fetch. Decodo's `gate.decodo.com:7000` requires a username and password. Keep any country or session settings in the username supplied by Decodo. Percent-encode URL credentials and keep the URL in private configuration. Other proxies keep checked-IP CONNECT. A provider refusal never triggers a switch to another provider or a direct connection.
- **Network boundary**. Every local DNS answer for the website and supported gateway must pass the address guard. Only the checked public gateway IP is dialed locally. The provider does its own destination lookup and must block private destinations at its exit. A hostname tunnel cannot guarantee that remote DNS matches the IP seen locally. If exact target IP pinning is required, use direct routing or a custom proxy that accepts checked IPs. Browser requests for IP literals are refused on the two hostname gateways. The gateway sees destination names and HTTP proxy authentication is sent over the connection to the gateway. Only use a trusted network and provider.
- `SCARLETT_WEB_CONCURRENCY=auto` lets the node find its own limit between 2 and 16 pages, starting at 4. It takes one more page after 20 healthy pages in a row: each proven with no timeout or `verifier_busy`, with at least half the limit running, while the relay helper's p90 time stays within 1.25× its five-minute median, CPU is under 70% and memory is not tight. It halves, never below 2, after 3 pages time out or are turned away as `verifier_busy` within 60 s, when the p90 passes twice the median, or under critical memory pressure. A lower limit only stops new pages; running pages always finish. The heartbeat advertises the limit as web capacity, and `scarlett-node status` shows it as `web_limit` (`limit_mode`, `limit`, `limit_reason`, `limit_changed_at`).
- A caught verifier misuse latches the same node-wide relay halt as for X. Web has no MPC fallback, so it stops until `scarlett-node relay-resume`. A first hop the verifier ended before opening the node's request is reported `execution_uncertain` and counts toward the relay rest described under keyed relay below. Web stops during a rest and starts again when it ends.

Known residual: a site that resolves to the node's own public IP behind NAT (hairpin) is not detected.

### Browser tier

Some sites answer a plain client with a bot check instead of the page, and some pages are empty until JavaScript runs. For those the coordinator sends a web job in **browser mode**, and the node renders the page in a hidden browser it runs itself.

- **What runs.** A pinned, bundled Python runtime with [Scrapling](https://github.com/D4Vinci/Scrapling) (`scrapling/0.4.15+scarlett.2`, Patchright driver) ships with the node; the operator installs nothing. The Scrapling build is Scarlett's fork ([teslashibe/Scrapling](https://github.com/teslashibe/Scrapling), release `v0.4.15-scarlett.2`), pinned by its wheel digest: upstream 0.4.15 plus handlers for DataDome, HUMAN (PerimeterX), Akamai, Imperva, AWS WAF, Kasada and Cloudflare. The browser is Chrome for Testing at a pinned version, which the node downloads once from Google's fixed URL, checks against a pinned archive digest and a per-file inventory, and keeps in its state directory. It is never the operator's Chrome or Edge and never reads their profiles, extensions or policies.
- **How a job runs.** The node checks the page's host against the egress guard first, renders the page in a fresh browser context, and after the page loads detects the bot-protection vendor and gets past its check within the job's budget: a device check or interstitial runs in place, Akamai's SEC-CPT challenge is answered, and a vendor layered behind another (Imperva in front of DataDome, say) is handled next. A hard ban (such as DataDome's `t=bv`) stops at once and is never retried. The browser launches as an ordinary desktop browser (one common screen, scale and colour profile in every frame, without the headless switches that give it away); pages never see the operator's own monitors or their layout. It then does two things at once: it uploads the rendered copy to the coordinator (`/browser-result`), and it re-fetches the page through the same verified relay as a relay job, sending the browser's exact User-Agent and only its anti-bot clearance cookies (`cf_clearance`, `datadome`, `_abck`, `sbsd`, `sec_cpt`, Kasada's `KP_UIDz` and the rest of a fixed allowlist the verifier also enforces). No other cookie is ever sent, and cookie values are never logged, uploaded or kept after the job. The re-fetch is skipped when the browser could not get past the site's check, or when the site answered the browser with HTTP 429: the site is rate-limiting the node's address, and asking again seconds later only extends the limit.
- **What the buyer gets.** When the re-fetch is not blocked and carries the page's content, the buyer receives it as a TLS-verified result that lists the cookie names sent. Otherwise the buyer receives the browser's copy, labelled as not TLS-verified: Scarlett signs it as received from the node, but did not see it on the wire.
- **Invisible and isolated.** New headless mode only. On macOS the browser runs as a background-only app with no window or Dock icon and never takes focus from the operator's front app; on Windows it creates no window and its processes run in a Job object. The Chrome sandbox is always on; the node never starts the browser without it. Every launch uses a fresh profile that the node creates under its state directory and seeds before the browser opens it, so that a page cannot reach the operator's machine: `mailto:`, `news:` and `snews:` links are blocked inside the browser instead of opening the mail or news app (with a web handler the node refuses as a second layer), a redirect to any non-web address fails, other external links stop at Chrome's own dialog, which the hidden browser never shows, and Bluetooth, USB, HID and serial requests and screen capture fail at once, as when a user cancels them. Camera and microphone are fake devices. The profile also has a mock keychain, muted audio, downloads off and every permission prompt denied, and crash dumps stay in node state. HOME, temporary and cache directories point into node state, and the helper inherits only an allowlist of environment variables.
- **Network.** Every page context goes through a loopback filtering proxy in the node, which applies the same host rules as a relay hop before any DNS lookup (so `.local`, `.lan`, single-label and other reserved names never reach the LAN or mDNS) and the same address guard after it, then pins the local connection as described above. The browser's own background traffic (updates, time, sign-in and the like) goes to a second loopback listener that refuses everything. QUIC is off and WebRTC may not send UDP outside the proxy. With `SCARLETT_WEB_EGRESS_PROXY` set, the filtering proxy chains through it, as the relay does.
- **Resources.** The helper starts on demand, or early when an offer suggests a browser job may follow, stays warm while jobs flow and stops after `SCARLETT_WEB_BROWSER_IDLE_SECONDS` without work. It runs at low CPU priority, is recycled after 50 pages or when its process tree's memory crosses a threshold scaled by capacity, and is killed above a higher one (`kill_bytes` in the heartbeat). On Linux both thresholds follow the node's cgroup memory limit when it is below host RAM (cgroup v2 `memory.max`, else v1 `memory.limit_in_bytes`), and the kill size leaves a quarter of that memory (at least 2 GiB) for the node, `/dev/shm` and the page cache, so in a container the browser is recycled or killed inside the container's limit: 14.75 GiB at 16 pages in a 24 GiB pod. On macOS it is also killed while it renders a page when the system reports critical memory pressure, or warn pressure with the helper above its recycle size, so the operator's machine comes first. It needs at least 8 GiB of memory (on Linux, physical memory or the cgroup limit, whichever is lower) and enough free disk for the runtime and browser. If preparing the tier fails, the node tries again after 60 seconds, doubling the wait up to an hour; with too little memory it does not try again until it restarts.
- **Captcha solvers (optional, operator-paid).** Some pages stop at a captcha a browser cannot pass alone: a slider, a Turnstile, reCAPTCHA or GeeTest widget, an AWS WAF puzzle. An operator who wants those pages can add their own accounts with [CapMonster Cloud](https://capmonster.cloud), [CapSolver](https://www.capsolver.com) or [2Captcha](https://2captcha.com): `SCARLETT_WEB_SOLVERS=capmonster,capsolver` plus one key file per provider (`SCARLETT_WEB_SOLVER_CAPMONSTER_KEY_FILE` and so on, absolute paths to files only you can read, mode 0600). Each challenge goes to the provider suited to it (CapMonster Cloud first for tokens, CapSolver for image and slider recognition, 2Captcha for the widest coverage) and falls back to the next one configured. Only the challenge goes to the provider: for a token, the site key and the page's address without its query string or fragment; for a slider or image puzzle, only the images. Never a proxy, cookies or the page. Spend counts when a task is sent, so a solve cut off by the job's deadline still counts toward the day's cap. You pay the providers directly; the node caps paid solves per page (`SCARLETT_WEB_SOLVER_MAX_SOLVES_PER_FETCH`, default 2) and estimated spend per UTC day (`SCARLETT_WEB_SOLVER_MAX_USD_PER_DAY`, default 1.00), keeping the day's total in its state directory. Keys are read once at start, go only to the browser helper and from there only to their provider, and are never logged or sent to the coordinator. The heartbeat names the providers you configured (never the keys) while you are under the day's cap, and the coordinator sends browser jobs for domains that needed a solver to such nodes first. The desktop app does not set solvers yet; storing the keys in the macOS keychain from its settings is the planned next step.
- **Platforms.** On by default with web on macOS and Linux. On Windows it ships in the installer but is off by default in this release; `SCARLETT_WEB_BROWSER=on` turns it on. On Linux the browser needs its shared libraries and unprivileged user namespaces for its sandbox; see [`packaging/INSTALL.md`](packaging/INSTALL.md).

The web entry in the heartbeat carries a `browser` object: `ready` with its capacity (1–4, inside web capacity), Chrome for Testing version and, when configured and under the day's cap, `solvers` (provider names), or `unavailable` with one reason: `disabled`, `web_unavailable`, `memory_low`, `disk_low`, `runtime_missing`, `runtime_invalid`, `browser_downloading`, `browser_download_failed`, `browser_invalid`, `deps_missing`, `sandbox_unavailable` or `helper_failed`. A browser job that cannot start reports `web_browser_unavailable`, and one whose browser failed with nothing proven reports `web_browser_failed`; neither changes the web service state.

Other executors exist for fixtures and earlier modes (`gateway`, `codex`, `codex-tlsn`); they are documented in the [reference](docs/REFERENCE.md).

**Warm X clients.** The node keeps one x-go client per X account, built at start and kept across jobs, so a job on a warm account does only its proven reads: x-go's two session-validation reads and two transaction-ID bootstrap fetches, which used to run unproven before every job (about 12 s around a 2 s proof), happen once per account. Each job's pinned exchanges and verifier token travel in its own request context, never in the shared client, and an X API request without a job behind it is refused. `x_read` reports `ready` once a client has validated the session against X, `configured` while one is still being built (or, for up to 15 seconds, after a rest ended or the session file was rewritten), and `auth_required`, `exhausted` or `unreachable` when the build failed, so a job is not needed to find out. The client is replaced in the background when the session file changes or X refuses the session, and a background refresh (`SCARLETT_X_REFRESH_SECONDS`, default 30 minutes) renews its transaction-ID material and asks X once whether the session still holds, without touching the jobs in flight. A check every 15 seconds builds a client for any account that has none (a new account, a new session file, a build that failed earlier) and drops the clients of removed accounts; a job builds a client itself only as a last resort. Details in the [reference](docs/REFERENCE.md).

## Security and trust model

**What a proof shows.** The response is exactly what the provider returned to exactly the request the job pinned. It does not show that the supplier's machine is honest, that a subscription is unused, or that X returned everything that exists. It is not on-chain settlement.

**MPC-TLS.** The node opens the connection to `x.com`, directly or through its configured X egress proxy, while the verifier jointly holds the TLS keys. The verifier can neither read the account's hidden values nor change what is sent.

**Keyed relay.** The node still opens the TCP connection, but the verifier is the TLS client and the only party holding the session keys. It decides what is sealed and sent with the node's real cookie and CSRF values. A node serving relay is therefore trusting its verifier with its X account. A dishonest or compromised verifier can make the node send one request of its own choosing per session as that account, read the answer, and learn chosen hidden bits from whether X accepts a distorted record; with the node's traffic to X it could read the values outright. The node cannot prevent this. It detects it afterwards: the verifier must open the request record once the response is complete, and the helper fails with `verifier sealed a request this node did not authorize` if the opening is malformed, if its key does not authenticate the record, or if the record holds something other than the node's own request. The node then logs one `ALERT keyed relay halted` line, stops listing relay in its heartbeat, declines relay offers, and keeps serving MPC-TLS. The halt is recorded in the node's state directory, so a restart does not re-arm relay; `scarlett-node status` shows `relay_halted` and `scarlett-node relay-resume` clears it once the operator has checked the verifier. Detection comes after the request has already been sent. A session that ends after the request went out but before the verifier opened it proves nothing about the verifier, since a verifier timeout, a dropped connection or a Mac that slept all end a session that way, and it never halts the node. The helper reports `verifier did not open this node's request record` and the read is reported `execution_uncertain`: the request went out with the account's cookie, so it is not run again automatically. The same holds however such a session ends: the connection drops, the verifier sends something out of turn, the session runs into its own deadline, or the job's deadline stops the helper while a relay read is with it. After three such sessions within 10 minutes the node rests keyed relay, X and web, for one minute. A rest that starts within an hour of the last one ending lasts twice as long as that one, up to 10 minutes, so a verifier restart that drops the sessions in flight costs a minute while a verifier that keeps withholding openings is held to the longest rest. It logs one `keyed relay resting until` line, advertises MPC only, shows `relay_rest_until` in `scarlett-node status`, and resumes on its own. A relay job that starts during the rest fails as `service_unavailable` before anything is sent; a job already running finishes. A verifier that withholds openings can still get about two sessions per cycle, plus one for each relay job running when the rest begins. Releases through 0.1.19 also halted on these sessions, under the text `verifier misused this node's X session`; from 0.1.20 the node removes a marker holding exactly that text when it starts and logs one line saying so. It never halts on such a marker, even one it cannot remove yet, and the desktop app shows no halt for one. With an honest verifier the account is used only for the four catalog reads; the verifier refuses a relay job for anything else, including the account's own feed and details.

Relay is on by default because every verifier is run by the network operator and the node already trusts it with its session. If you would rather not extend that trust, set `SCARLETT_X_RELAY=0` and the node serves MPC-TLS only. Either way, prefer an account kept for this purpose over a personal one. Keyed relay is new and has not yet been reviewed by an outside cryptographer.

**Web pages.** For a relay web job the verifier is the TLS client and the node only carries ciphertext, so the node can neither read nor change the page, and nothing secret of the operator's is sent: the request carries fixed headers and, for a browser job's re-fetch, only the browser's pinned User-Agent and allowlisted clearance cookies, which the verifier checks. What the buyer gets is Scarlett's signed statement of what its verifier received, not a zero-knowledge proof. A browser job's rendered copy is different: Scarlett did not see it on the wire, so it is labelled not TLS-verified and signed only as received from the node. The site sees the node's address (or its proxy's), and a web job fetches whatever public page a buyer names, so the egress guard, not the buyer, decides what the node may reach: only public addresses, for the relay and for every connection the browser makes.

**Verifier connection.** Both proof helpers encrypt the token and TLSNotary control traffic and verify the verifier's certificate and hostname against the pinned Mozilla roots (or `SCARLETT_VERIFIER_CA_FILE` for a private CA). There is no plaintext fallback, and the verifier address can only come from local configuration, never from a lease.

**Local state.** Pairing writes a private `identity.json` (0600) in a 0700 state directory. The journal stores no provider credentials, verifier tokens, prompts or complete leases. Account files, session files and `node.env` must stay private.

**Known gaps.** Committed job identities are not yet cryptographically verified against the Solana program. Usage limits are checked after inference rather than imposed as an upstream spending ceiling. Request headers other than `Host` are not pinned, so a dishonest node can hide short extra bytes inside a cookie value, up to its length limit. See the [reference](docs/REFERENCE.md) for the full list.

## Configuration

Settings come from the environment, typically via `~/.config/scarlett-node/node.env`; see [`packaging/node.env.example`](packaging/node.env.example). The most used variables:

| Variable | Meaning |
| --- | --- |
| `SCARLETT_COORDINATOR` | HTTPS origin of the coordinator the node polls |
| `SCARLETT_PROFILE` | Profile name sent when pairing and heartbeating |
| `SCARLETT_EXECUTOR` | Execution mode; `services` for proven community work |
| `SCARLETT_SERVICES` | Which services to serve: one or more of `codex`, `x_read`, `reddit_read` and `web` |
| `SCARLETT_VERIFIER` | `host:port` of the operator-run TLSNotary verifier |
| `SCARLETT_VERIFIER_CA_FILE` | Absolute PEM path for a private verifier CA; control connection only |
| `SCARLETT_COORDINATOR_CA_FILE` | Absolute PEM path adding roots for the coordinator transport only |
| `SCARLETT_PROVER` | Path to the `scarlett-prover` helper when it is not beside the node |
| `SCARLETT_CODEX_HOME` | Absolute Codex home holding a writable `auth.json` (single-account mode) |
| `SCARLETT_X_SESSION` | Absolute path to a private x-go session JSON file (single-account mode) |
| `SCARLETT_REDDIT_SESSION` | Absolute path to a private Reddit session JSON file (single-account mode) |
| `SCARLETT_ACCOUNTS_FILE` | Absolute path of the multi-account registry, if not in the state directory |
| `SCARLETT_X_RELAY` | Serve X and Reddit jobs proven by keyed relay; `0` serves MPC-TLS only |
| `SCARLETT_CODEX_CONCURRENCY` | Total simultaneous Codex jobs across accounts |
| `SCARLETT_X_CONCURRENCY` | Total simultaneous X jobs across accounts, 1–32 (headless and desktop Device settings) |
| `SCARLETT_REDDIT_CONCURRENCY` | Total simultaneous Reddit jobs across accounts, 1–32 (headless and desktop Device settings; capped at 32 by the coordinator contract in `api/node-v1.openapi.yaml`) |
| `SCARLETT_REDDIT_EGRESS_PROXY` | Optional HTTP `CONNECT` or SOCKS5 proxy for Reddit session validation and proofs; desktop uses private state file `reddit-egress-proxy`; Webshare sticky endpoints are assigned per account |
| `SCARLETT_X_EGRESS_PROXY` | Optional HTTP `CONNECT` or SOCKS5 proxy for every X login, API request and proof connection; desktop uses private state file `x-egress-proxy`; Webshare sticky endpoints are assigned per account |
| `SCARLETT_X_ACCOUNT_CONCURRENCY` | Optional ceiling per authenticated X account, 1–32; CLI default 32 retains the registry limit, desktop sets 1 |
| `SCARLETT_WEB_CONCURRENCY` | Simultaneous web pages, 1–32, or `auto` to adapt between 2 and 16 from 4 (default 4) |
| `SCARLETT_WEB_EGRESS_PROXY` | Optional HTTP `CONNECT` proxy for web targets, such as a US-region residential proxy; desktop uses private state file `web-egress-proxy`; never logged or reported |
| `SCARLETT_WEB_BROWSER` | `on` or `off`: the hidden browser tier for web jobs in browser mode. Default `on` with web on macOS and Linux, `off` on Windows |
| `SCARLETT_WEB_BROWSER_CONCURRENCY` | Pages the browser renders at once, 1–16 and at most `SCARLETT_WEB_CONCURRENCY` (with `auto`, at most its current limit, which starts at 4; set web explicitly for more browser pages, such as 16 for 8 or 24 for 16); default 1 below 16 GiB of memory, else 2. In the desktop app, this is **Device settings → Browser pages at once** (Auto passes nothing; 1–4 pass through, capped at a fixed Web pages at once) |
| `SCARLETT_WEB_BROWSER_IDLE_SECONDS` | How long an idle browser stays up, 30–3600 (default 120) |
| `SCARLETT_WEB_DAEMON_LOG` | `1` logs every web hop's steps on the node and in its relay helper daemon (`web daemon:` lines in the node log); without it the daemon logs only stuck hops and verifier trouble. Never logs tokens, URLs or target addresses |
| `SCARLETT_WEB_SOLVERS` | Optional operator-paid captcha solvers for the browser tier: a comma list of `capmonster`, `capsolver` and `2captcha` (needs the browser tier) |
| `SCARLETT_WEB_SOLVER_CAPMONSTER_KEY_FILE`, `SCARLETT_WEB_SOLVER_CAPSOLVER_KEY_FILE`, `SCARLETT_WEB_SOLVER_2CAPTCHA_KEY_FILE` | Absolute path of each listed provider's key file: a private (0600) regular file holding the key alone; never logged or reported |
| `SCARLETT_WEB_SOLVER_MAX_SOLVES_PER_FETCH` | Paid solves per page, 1–4 (default 2) |
| `SCARLETT_WEB_SOLVER_MAX_USD_PER_DAY` | Estimated solver spend per UTC day, in dollars (default 1.00); at the cap the browser runs without a solver until the next day |
| `SCARLETT_WEB_SOLVER_EXPERIMENTAL` | `on` lets the solvers take DataDome's jigsaw slider and Turnstile challenge pages, which the providers do not document as stable (default `off`) |
| `SCARLETT_X_REFRESH_SECONDS` | How often each warm X client refreshes its transaction-ID material and re-checks its session with X in the background (default 1800) |
| `SCARLETT_STATE_DIR` | Private directory for identity, journal and account health |
| `SCARLETT_BID` | Standing assignment bid; lower wins |
| `SCARLETT_INFERENCE_TIMEOUT_SECONDS` | Per-job Codex/gateway deadline, and the bound on one X request or client build; an x_read job runs to its lease deadline less 15 s |
| `SCARLETT_MAX_INPUT_BYTES` | Largest prompt or serialized X request the node accepts |
| `SCARLETT_MAX_OUTPUT_TOKENS` | Largest Codex completion the node accepts |
| `SCARLETT_JOURNAL_MAX_RECORDS` | Ceiling on unfinished journal attempts; a full journal refuses new work. Finished receipts do not count |
| `SCARLETT_JOURNAL_MAX_RECORD_BYTES` | Largest single journal record |
| `SCARLETT_JOURNAL_MAX_TOTAL_BYTES` | Space reserved for unfinished attempts |
| `SCARLETT_JOURNAL_MAX_TERMINAL_RECORDS` | Finished receipts kept for replay protection; the oldest are removed early beyond it |
| `SCARLETT_JOURNAL_MAX_TERMINAL_BYTES` | Space for finished receipts |

Defaults, ranges and the verifier-host variables are in the [reference](docs/REFERENCE.md).

### Everyday commands

```sh
scarlett-node status                       # private local JSON observation
scarlett-node drain                        # stop taking work; persists across restarts
scarlett-node resume
scarlett-node relay-resume                 # clear a keyed-relay halt after checking the verifier
scarlett-node web-runtime check            # verify the bundled web runtime; --with-browser also fetches and probes the browser
scarlett-node accounts add codex work /absolute/private/codex-home 1
scarlett-node accounts add x_read research /absolute/private/x-session.json 1
scarlett-node accounts add reddit_read r01 /absolute/private/reddit-session.json 1
scarlett-node accounts list
scarlett-node accounts reconnect x_read research   # replace an expired X session; cookie JSON on stdin
scarlett-node accounts reconnect reddit_read r01  # replace a Reddit session; session JSON on stdin
scarlett-node accounts login-x research 1        # browser login with hidden prompts and verification code
scarlett-node accounts login-x research 1 reconnect # verify saved session first, then recover if expired
```

Reddit account registration accepts the saved `{username,token,cookies,proxy}` session schema. The node verifies each identity with Reddit's `MeContext` through its sticky proxy, rejects duplicate identities, and binds the verified identity to the exact credential bytes. Reconnect requires the same Reddit identity. The desktop **Connect a Reddit session** form uses the same verified flow.

## Development

Go module `github.com/teslashibe/scarlett-node` on Go 1.26; the Rust proof helper in `prover/` pins Rust 1.95 through `prover/rust-toolchain.toml`.

```sh
go build ./...
go vet ./...
go test ./...

cd prover && cargo test
```

CI ([`ci.yml`](.github/workflows/ci.yml)) runs `gofmt` over first-party Go files, `go build`, `go vet`, `go test -race ./...` and `cargo test --locked`. The gateway is used only through the public `github.com/teslashibe/open-agent-api/pkg/codex` package at a pinned release; `third_party/x-go`, `third_party/reddit-go` and `third_party/impersonate-go` are pinned snapshots with source hashes in `UPSTREAM.json`.

The live X check is opt-in and uses a real X session, calling read methods only:

```sh
go test -tags xlive -run TestXLive ./internal/worker
```

It needs the environment variables listed in `internal/worker/xlive_test.go`. Other entry points: `scripts/package.sh VERSION` builds a checksummed native bundle, the `Dockerfile` builds the image used by the unpaid Docker fixture, and the desktop app has its own build steps in [`desktop/README.md`](desktop/README.md). Windows runtime notes are in [`docs/WINDOWS-RUNTIME.md`](docs/WINDOWS-RUNTIME.md).

## Contributing and security reporting

There is no separate contributing guide or security policy yet. Open an [issue](https://github.com/teslashibe/scarlett-node/issues) for bugs, questions and security reports. Pull requests must keep `go build ./...` and `go test ./...` passing, keep the `node-v2` wire schema and fixtures aligned with the Go structs, and never log secrets or weaken deadline and fence protections.

---

<p align="center">
  <sub>
    <a href="docs/REFERENCE.md">Technical reference</a> ·
    <a href="https://network.scarlett.ai/docs/">Operator docs</a> ·
    <a href="packaging/INSTALL.md">Install</a> ·
    <a href="desktop/README.md">Desktop</a> ·
    <a href="api/node-v1.openapi.yaml">node-v2 wire API</a> ·
    <a href="api/x-request-catalog.json">X request catalog</a> ·
    <a href="https://github.com/teslashibe/scarlett-node/issues/1">Roadmap gaps (issue #1)</a>
  </sub>
</p>

### Interactive X login

The desktop Sign in to X form and `accounts login-x ID CONCURRENCY` use a local browser helper. Enter the X username and password, then supply any verification code requested by X. There is no authenticator seed field. Passwords and codes stay in the active local operation; only a session verified through Go is saved. An existing account's session is kept when verification fails. New browser sessions save the verified X account ID in the canonical `twid` cookie field. Reconnect checks that ID when available; older imported cookies without it cannot establish historical identity, so replacement follows the operator's chosen local ID and verified username.

Use the reconnect checkbox or the final `reconnect` CLI argument for an existing local account. Reconnect first checks its saved session and retains its proxy. Browser profiles persist on this device; pending challenges expire after at most four minutes. Cancel, close the app or restart the helper to discard a pending login. Restarted challenges require a new login. A cooldown or transient failure does not trigger another password submission.

See [local browser runtime packaging](docs/x-browser-runtime.md) for supported Chrome installations, packaged native resources and the Docker companion service. Builds without that runtime still support browser-profile import and cookie paste.

For trusted native automation, `accounts login-x` without arguments uses protected JSON-lines stdin. Keep the owner pipe open for the conversation; send `start` with account ID, concurrency, username and password, then `continue` with the returned challenge ID and code, or `cancel` with the matching account ID. Never place credentials in arguments, scripts, logs or coordinator payloads. Pending output contains only account and challenge presentation fields.

For persistent-browser Reddit sign-in, use `scarlett-node accounts login-reddit <id> [reconnect]` in a terminal (credentials are read without echo and never passed in argv) or `scarlett-node accounts login-reddit` with no arguments over protected JSON-lines stdin (`start`, `continue`, `harvest`, `cancel`). Each Reddit account opens its own dedicated persistent Chrome profile through its sticky Webshare proxy (`SCARLETT_REDDIT_EGRESS_PROXY` or `reddit-egress-proxy`), uses the ordinary Reddit browser recipe without CapSolver, keeps challenges open in the same window until completed, harvests authenticated `token_v2`, `reddit_session` and `csrf_token` cookies, and verifies `/api/v1/me` through the sticky proxy before registering the account with concurrency `1`. To sign in a selected list of up to 100 Reddit account IDs strictly one at a time with resumable per-account status (`pending`, `challenge`, `success`, `failed`), use `scarlett-node accounts login-reddit-batch [status|cancel|clear]` or `accounts login-reddit-batch` over protected JSON-lines stdin (`start`, `resume`, `step`, `continue`, `harvest`, `cancel`, `status`, `clear`). Existing sessions are preserved and never bulk-overwritten.

Offline fixtures cover the operation lifecycle and account replacement. They do not establish live X access; a release smoke test must separately verify login, code continuation and subsequent session reuse on each supported platform.

## X readiness, pacing and throughput

Each verified X identity has one execution lane and a shared local quota domain. Adding another session for the same X identity does not add capacity. Reusing an identity on another node does not create independent provider quota; these checks currently cover one node.

The node accepts up to 32 X accounts and 100 Reddit accounts, but account count alone does not raise the job limit. Set `SCARLETT_X_CONCURRENCY` and `SCARLETT_REDDIT_CONCURRENCY` from 1 to 32 on a headless node, because the coordinator contract (`api/node-v1.openapi.yaml`) caps per-service `capacity`, `in_flight` and `active_leases` at 32. In the desktop app, use **Device settings → Maximum simultaneous X and Reddit jobs** (1–32, default 2). Actual parallelism is the smallest of that setting, ready distinct accounts and available provider quota. For example, after connecting 12 X accounts or 62 Reddit accounts, raise the desktop limit up to 32 or set `SCARLETT_X_CONCURRENCY=12` / `SCARLETT_REDDIT_CONCURRENCY=32` headlessly; leaving it at 2 still runs only 2 jobs per service at once. Changes apply the next time the node starts.

Heartbeats report the physical configured ceiling separately from current runnable capacity. Managed accounts expose bounded aggregate account counts and readiness for search, profile, post and thread. Operation capacities overlap and must never be added together. A known eligibility deadline posts the node's availability at that deadline while the heartbeat stays held; dispatch still checks the selected identity and session before accepting the immutable request. Inherited unresolved X journals hold X admission until reconciliation because those records cannot prove their original account identity.

`SCARLETT_X_PACING_MODE` defaults to `conservative`, which spreads requests through the observed provider window. The opt-in `quota_budget` mode uses the configured minimum gap while complete, unexpired headers for that operation show remaining quota above a twenty-percent reserve, with a minimum reserve of two requests. Every authenticated dispatch, including validation and pagination, debits the shared budget under the pacing mutex. Stale or concurrent headers cannot replenish an active window. A later page can wait when the preceding page reaches the reserve; the buyer page count does not reserve provider quota in advance.

Authoritative reset headers permit a cooldown until reset plus 50 milliseconds. Unknown rate-limit denials retain the fifteen-minute fallback. Positive bounded jitter is added after the fixed gap or quota floor. Private diagnostics separate fixed-gap, jitter, voluntary spread and reset waits and retain bounded numeric quota snapshots with observation, capture and next-eligibility timestamps. The compatibility aggregate wait phases overlap the detailed phases and must not be summed with them. Quota observations are in-memory scheduling evidence, so a process restart requires fresh headers before burst eligibility can resume.

The node always sends the full heartbeat shape. A heartbeat the coordinator rejects (400, or 413 above 32 KiB) is logged and backed off like any other failed heartbeat; the node no longer falls back to the older generic shape. Rolling back the node preserves account and journal safeguards; older diagnostic readers may discard the newer optional local telemetry history.
