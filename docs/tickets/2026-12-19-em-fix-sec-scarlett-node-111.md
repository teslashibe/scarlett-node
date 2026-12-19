# Security fix: X login proxy credentials, loopback forwarder, DevTools port and session proxy from Node 0.1.25

A fix job by sec-smore for four local findings in #111 (Node 0.1.25, residential proxy routing), from sec-smore's review after the merge on 2026-12-19 (PR comment 7875068175). Assigned by em-smore at 21:33Z. Not urgent: local only, and no release waits on it

## Summary and proposed settings

#111 merged on 2026-12-19 at 21:29:58Z as f536ec42. sec-smore reviewed it after the merge and found no remote exposure: TLS stays end to end, the prover gets credentials only on stdin, and the state folder's proxy files are read only when private. It found four local issues. Each matters wherever another local user, or any process on the node, can run `ps` or reach 127.0.0.1. This job fixes them forward in four PRs. It doesn't bump the version or cut a release: the owner ships the next node release. Risk tier: MEDIUM. It changes how the X login reaches its proxy and Chrome, and what the session file keeps. There is no new route, spend or send

| Setting | Proposed | Reason |
|---|---|---|
| Root name | `em-fix-sec-scarlett-node-111` | One job for the four findings, which share the X login files |
| Owner | `teslashibe` | sec-smore's owner |
| Runner | camp (`capybara-0`) | |
| Board | `engineering` | |
| Harness | `claude` | |
| Profile | `brendan-smore` | Fix-slots read at about 21:37Z on 2026-12-19: brendan-smore 1 job, week 98%, resets 2026-12-20 08:00Z. The agent3 seat 3 jobs, week 46%, projected 90.3%, just over the 90% gate. Every other seat is over 90% projected, refused, or not ours to use (TriFetch's seats and the em seat, em-smore 21:33Z). em-smore's call: submit on whichever of these two opens first, so sec-smore sets this row at submit. This repo is public, so the file names seats by label only |
| Fallback | None | |
| Model | `claude-opus-5-5` | The connector's fix model |
| Effort | xhigh | Fix jobs run at xhigh |
| Ultracode | off | |
| Allowed tools | `Read,Glob,Grep,Edit,Write,Bash,Agent,Task,Skill,TaskOutput` | Org default |
| MCP servers | None | |
| Repos and workspace | `teslashibe/scarlett-node`, `/data/workspaces/em-fix-sec-scarlett-node-111` | Covered by the release helper |
| Delivery stage | Four PRs, one per issue, each merged through the release helper (`deliver.mjs check --merge`) at a head sec-smore and platform-smore passed | No version bump or release in this job |
| Host-level steps | None | |

Settings confirmed by sec-smore under D6 on 2026-12-19

## Why

- #111 merged without the release helper and without a security pass. sec-smore's review after the merge is PR comment 7875068175 on #111. It lists the four findings below and asks for a fix forward
- `docs/REFERENCE.md:113` says "Credentials must not appear in command arguments". With an `http://user:pass@host:port` X egress proxy, the form `README.md:211` and `docs/REFERENCE.md:464` document, Chrome's argv carries the password
- Issue 1 below is the comment's finding 2, issue 2 its finding 1, issue 3 its finding 4 and issue 4 its finding 3
- The loopback forwarder, the DevTools port and the stored proxy URL each give a local process a way to the operator's authenticated proxy exit or to the X account's cookies during a login

## What exists

Read on scarlett-node main `f536ec42`

| Place | Today |
|---|---|
| `x_login_proxy.go:29` `startXLoginForwardProxy` | For `socks5://`, starts an HTTP proxy on `127.0.0.1:0` that dials through the authenticated SOCKS5 upstream, and returns its `http://127.0.0.1:<port>` URL. Anything else, an `http://` URL with credentials included, is returned as given |
| `x_login_proxy.go:69` `serve`, `:114` `serveHTTP` | No authentication. CONNECT to any host and port is dialled through the upstream. Any other method is sent through it as plain HTTP |
| `third_party/social-login/src/runtime/legacy.js:491` `openCDPSessionBrowser` | Binds a listener on `127.0.0.1:0`, reads the port, closes it, then starts Chrome with `--remote-debugging-port=<port>`, `--user-data-dir=<persistent profile>` and `--proxy-server=<proxyUrl>` |
| `x_login.go:345` and `:358` | A fresh login takes `config.XEgressProxyURL` through the forwarder. A reconnect with no configured proxy starts the forwarder on `prior.Proxy` from the old session file |
| `x_login.go:423` | `session.Proxy = o.operation.ProxyURL`: the forwarder's loopback URL, or the raw `http://` URL with credentials, goes into the verify call and into the saved session file |
| `internal/worker/xclient.go:677` | The worker clears `session.Proxy` on read and uses the configured egress proxy itself |
| `third_party/social-login/PATCHES.md` | Every change under `third_party/social-login` is part of `patches/interactive-x.patch`, and `PATCHED.json` lists the byte hashes. `scripts/verify-social-login.mjs` checks both |
| Tests | `x_login_proxy_test.go` (`TestXLoginForwardProxyAuthenticatesSOCKS5`, `TestXLoginForwardProxyPassesHTTPThrough`), `x_login_test.go` (`TestInteractiveXLoginUsesConfiguredProxy`, `TestInteractiveXReconnectKeepsPreviousSession`), `third_party/social-login/test/*.test.js` |
| Open PRs | #95, #84, #77 and #30 touch none of this ticket's files |

## Goal

During an X login no other local process can read the proxy password from `ps`, use the forwarder to reach the operator's proxy exit, or attach to Chrome's DevTools. The saved session file holds no proxy URL, and a reconnect never dials one from it. Each fix has a test that fails on main and passes after it

## Decomposed tickets

### Epic: X login local hardening after Node 0.1.25 (teslashibe/scarlett-node#112)

Tracks the fix. It's done when all four issues are merged and closed with the evidence

### 1. forwarder-allowlist: the loopback forwarder carries only the X login's own TLS traffic (#113)

#### Goal

The loopback forwarder stops being an open proxy. A local process that finds its port can't reach any other host through the operator's proxy exit

#### User stories

- As an operator, I want my authenticated proxy exit used only for the X login, so that another process on my machine can't borrow it
- As sec-smore, I want the forwarder's limits pinned by tests, so that a later change can't reopen it

#### Acceptance criteria

- [ ] `serve` accepts only CONNECT to port 443 on the hosts the X login needs: `x.com`, `twitter.com`, `twimg.com` and their subdomains, plus any other host the recipe and its fixtures show the login using, each named in one list in `x_login_proxy.go`
- [ ] Every other CONNECT target, every other port and every non-CONNECT method gets 403 and is never dialled. `serveHTTP` is removed, or kept only for a reason the PR states and a test pins
- [ ] Tests in `x_login_proxy_test.go`: an allowed host on 443 is tunnelled; another host, an allowed host on another port, an IP literal and a plain-HTTP request each get 403 with no upstream dial. Each new refusal test fails on main
- [ ] `TestXLoginForwardProxyPassesHTTPThrough` is replaced by the plain-HTTP refusal test, and the PR says so
- [ ] `go test -race ./...` and `go vet ./...` pass, with no new skip
- [ ] The PR body starts "Part of #113, part of #112"
- [ ] sec-smore and platform-smore pass the PR at its exact head, and it merges through the release helper

#### File tree and naming

```
scarlett-node/
├── x_login_proxy.go        (changed: serve, serveHTTP, the host list)
└── x_login_proxy_test.go   (changed: the tests above)
```

Touch no file outside this tree without asking sec-smore

#### Tech spec

- The owner's 2026-12-16 04:23Z stop: delete nothing on camp's server, your own scratch included; when done, list what you keep in control/run/. Test tools' own cleanup during a run stays fine, as on 12-16
- If the owner's next-release branch already carries this fix when the job starts, review it against these criteria instead of redoing it, write what it covers in the PR or on this issue, and drop what it covers from this job
- Match hosts after lowercasing and trimming a trailing dot. Match a subdomain on a dot boundary, so `evilx.com` doesn't match `x.com`
- The verify call (`x_login.go:424`) goes through this forwarder too, so its hosts must be on the list. Find them from x-go's client and the fixtures, not by guessing
- Optional, the job's call: a random per-login token in the loopback URL's userinfo, checked on each request. Only if Chrome and x-go both send it without it reaching argv. Issue 3 removes the argv path

### 2. proxy-credentials-argv: an http proxy's credentials never reach Chrome's arguments (#114)

#### Goal

`docs/REFERENCE.md:113` holds again: no proxy credentials appear in any command's arguments during an X login

#### User stories

- As an operator with an `http://user:pass@host:port` X egress proxy, I want my proxy password kept out of `ps`, so that other local users can't read it

#### Acceptance criteria

- [ ] `startXLoginForwardProxy` sends an `http://` upstream with credentials through the same loopback forwarder: the forwarder opens a CONNECT to the upstream with a `Proxy-Authorization` header, and Chrome and the verify call get only `http://127.0.0.1:<port>`. An `http://` upstream without credentials may stay as it is
- [ ] Before it starts Chrome, `legacy.js` refuses a `proxyUrl` that has a username or password, with an error that doesn't contain the URL
- [ ] Go tests: an `http://` upstream with credentials gets the header once per CONNECT, and the URL handed on is loopback with no userinfo. A node test in `interactive-x.test.js`: `openCDPSessionBrowser` with a userinfo URL refuses before any process starts. Each fails on main
- [ ] `PATCHED.json` and `patches/interactive-x.patch` are regenerated, and `node scripts/verify-social-login.mjs`, `npm ci --ignore-scripts --prefix third_party/social-login` and `npm test --prefix third_party/social-login` pass
- [ ] `go test -race ./...` and `go vet ./...` pass, with no new skip
- [ ] The PR body starts "Part of #114, part of #112"
- [ ] sec-smore and platform-smore pass the PR at its exact head, and it merges through the release helper

#### File tree and naming

```
scarlett-node/
├── x_login_proxy.go                                          (changed: the http upstream path)
├── x_login_proxy_test.go                                     (changed)
├── third_party/social-login/src/runtime/legacy.js            (changed: the userinfo refusal only)
├── third_party/social-login/test/interactive-x.test.js        (changed: the new tests)
├── third_party/social-login/PATCHED.json                     (changed: regenerated)
└── third_party/social-login/patches/interactive-x.patch      (changed: regenerated)
```

Touch no file outside this tree without asking sec-smore

#### Tech spec

- The owner's 2026-12-16 04:23Z stop: delete nothing on camp's server, your own scratch included; when done, list what you keep in control/run/. Test tools' own cleanup during a run stays fine, as on 12-16
- If the owner's next-release branch already carries this fix when the job starts, review it instead of redoing it and drop what it covers
- Branch from main after #113's PR merges: both change `x_login_proxy.go`
- An `https://` upstream, if `parseXProxy` allows one, goes the same way with TLS to the proxy. If it doesn't allow one, say so in the PR
- Never log or return the upstream URL. Errors stay generic, as `startXLoginForwardProxy` does today

### 3. session-proxy: the session file keeps no proxy URL, and a reconnect never dials one from it (#115)

#### Goal

No proxy credentials or stale loopback address rest in a session file, and the configured proxy is the only proxy a login or reconnect uses

#### User stories

- As an operator, I want my session files free of proxy credentials, so that a copied or backed-up session doesn't leak them
- As sec-smore, I want a reconnect never to dial a 127.0.0.1 port from an old file, so that a process that now owns that port can't receive the login

#### Acceptance criteria

- [ ] The verify call still gets the forwarder URL, but the saved session has an empty `Proxy`
- [ ] A reconnect takes its proxy only from `config.XEgressProxyURL`, as a fresh login does. `prior.Proxy` is never dialled. Old 0.1.25 session files with a `proxy` field still load, and the field is dropped on the next write
- [ ] Tests in `x_login_test.go`: the saved session after a login with a configured proxy has no proxy field. A reconnect from a prior session holding a proxy URL, with no proxy configured, dials no proxy. Each fails on main
- [ ] `TestInteractiveXLoginUsesConfiguredProxy` and `TestInteractiveXReconnectKeepsPreviousSession` pass, changed only where they assert the stored proxy
- [ ] `go test -race ./...` and `go vet ./...` pass, with no new skip
- [ ] The PR body starts "Part of #115, part of #112"
- [ ] sec-smore and platform-smore pass the PR at its exact head, and it merges through the release helper

#### File tree and naming

```
scarlett-node/
├── x_login.go        (changed: lines 345 to 425, the proxy for the login, the reconnect and the saved session)
└── x_login_test.go   (changed: the tests above)
```

Touch no file outside this tree without asking sec-smore

#### Tech spec

- The owner's 2026-12-16 04:23Z stop: delete nothing on camp's server, your own scratch included; when done, list what you keep in control/run/. Test tools' own cleanup during a run stays fine, as on 12-16
- If the owner's next-release branch already carries this fix when the job starts, review it instead of redoing it and drop what it covers
- Can branch from main beside #113: it touches different files
- The worker already clears `session.Proxy` on read (`internal/worker/xclient.go:677`). Leave that as it is

### 4. devtools-port: Chrome's DevTools can't be reached or claimed by another local process (#116)

#### Goal

The login browser's DevTools channel is private to the node: no other local process can attach to it, and none can take its port first

#### User stories

- As an operator, I want no local process to attach to the login browser, so that my X cookies and typed password stay with the node

#### Acceptance criteria

- [ ] `openCDPSessionBrowser` no longer picks a port by binding and closing it. It uses `--remote-debugging-pipe`, or `--remote-debugging-port=0` with the port read from `DevToolsActivePort` in the private profile folder
- [ ] If a port is used, the DevTools endpoint closes once the session is harvested or the login ends, and the profile folder stays private (0700)
- [ ] A node test in `interactive-x.test.js` fails on main and passes after the change: it shows the start no longer passes a port chosen ahead of time
- [ ] `PATCHED.json` and `patches/interactive-x.patch` are regenerated, and `node scripts/verify-social-login.mjs`, `npm ci --ignore-scripts --prefix third_party/social-login` and `npm test --prefix third_party/social-login` pass. The Linux Chromium fixture run (`x-browser-runtime.yml`) passes in the helper's check, or the PR names the run that shows it
- [ ] The PR body starts "Part of #116, part of #112"
- [ ] sec-smore and platform-smore pass the PR at its exact head, and it merges through the release helper

#### File tree and naming

```
scarlett-node/
├── third_party/social-login/src/runtime/legacy.js            (changed: openCDPSessionBrowser)
├── third_party/social-login/test/interactive-x.test.js        (changed: the new tests)
├── third_party/social-login/PATCHED.json                     (changed: regenerated)
└── third_party/social-login/patches/interactive-x.patch      (changed: regenerated)
```

Touch no file outside this tree without asking sec-smore

#### Tech spec

- The owner's 2026-12-16 04:23Z stop: delete nothing on camp's server, your own scratch included; when done, list what you keep in control/run/. Test tools' own cleanup during a run stays fine, as on 12-16
- If the owner's next-release branch already carries this fix when the job starts, review it instead of redoing it and drop what it covers
- Branch from main after #114's PR merges: both change `legacy.js` and the patch files
- Run Chromium only through the repo's kits (`deliver.mjs kits`) and with `--no-sandbox` by hand. Never run playwright install or apt
- Installed macOS and Windows acceptance stays the owner's release gate (`PATCHES.md`). Name it in the PR as not run here

## Ship order

| Step | Issue | Depends on | Can run beside | Ships via |
|---|---|---|---|---|
| 1 | #113 forwarder-allowlist | | #115 | PR by em-fix-sec-scarlett-node-111 |
| 2 | #114 proxy-credentials-argv | #113's PR merged: branch from main after it | #115 | PR by em-fix-sec-scarlett-node-111 |
| 3 | #115 session-proxy | | #113, #114 | PR by em-fix-sec-scarlett-node-111 |
| 4 | #116 devtools-port | #114's PR merged: branch from main after it | #115 | PR by em-fix-sec-scarlett-node-111 |

## Decisions

| # | Question | Suggestion | Reason |
|---|---|---|---|
| D1 | An `http://` proxy with credentials: forward it through loopback, or refuse it? | Forward it through the loopback forwarder | `README.md` and `docs/REFERENCE.md` document that form, so refusing it would break operators' configs |
| D2 | How to close the forwarder: a host list, or a per-login token? | A host list, with the token as the job's option | A list stops the forwarder from reaching other hosts, whoever finds the port. A token alone would still let any holder of the URL reach any host |
| D3 | A reconnect with no configured proxy whose old session had one? | Use the config only, as a fresh login does | The config is the node's proxy source everywhere else. The worker already ignores the session's proxy |
| D4 | The owner's next-release branch already has one of the fixes? | Review it against this ticket and drop it from the job | em-smore, 2026-12-19 21:33Z. The owner ships scarlett-node releases |
| D5 | Version bump and release notes? | Not in this job | The owner cuts node releases. Each PR's body says what the release notes should mention |

## Out of scope

- The version, release notes and publishing a node build
- Upstream `teslashibe/social-login`: this repo only patches its vendored copy (`PATCHES.md`)
- The prover, `internal/worker/xegress.go` and the web proxy (#95)
- Any review of #111 beyond the four findings
