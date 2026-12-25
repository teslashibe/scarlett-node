# Raise Reddit capacity and preserve browser sign-in

Draft 2026-12-25: increase Reddit account slots and expose the existing persistent-browser Reddit login path

Updated 2026-12-25: add bounded, resumable sequential Reddit batch login to issue 2

## Summary and proposed settings

Ship a signed Scarlett node release that accepts up to 100 Reddit sessions per service and allows up to 100 simultaneous Reddit jobs, preserving all existing accounts, sticky proxies, live jobs and every other service limit. Expose the existing persistent-browser Reddit login and cookie harvest through `accounts login-reddit` and the desktop account UI, including bounded batches that process selected accounts strictly one at a time

Tracked in teslashibe/scarlett-node#140, #141 and #142

| Setting | Proposed | Reason |
|---|---|---|
| Root name | `scarlett-reddit-100-slots-20261225` | One bounded node release |
| Owner | `teslashibe` | Brendan owns this request |
| Runner | camp (`capybara-0`) | Approved release path |
| Board | `engineering` | Scarlett node implementation |
| Harness | `antigravity` | Brendan selected Gemini on Antigravity |
| Provider | None | Antigravity uses its own model seat |
| Profile | `brendan-antigravity` | Only Antigravity seat; currently week 100%, resets December 28, one existing job |
| Fallback | None | No other Antigravity seat |
| Model | `gemini-4-neon-medium` | Brendan selected Neon medium |
| Effort | medium | Bounded one-repository change |
| Ultracode | off | No multi-agent review workflow requested |
| Allowed tools | `Read,Glob,Grep,Edit,Write,Bash,Agent,Task,Skill,TaskOutput` | Camp configuration |
| MCP servers | None | Source, tests and release helper suffice |
| Repos and workspace | `teslashibe/scarlett-node`, `/data/workspaces/scarlett-reddit-100-slots-20261225` | Only this repository |
| Delivery stage | merged and release published through the org's delivery path | Node update is a host-level step |
| Host-level steps | Brendan or supervisor updates the desktop node, then connects saved Reddit sessions | Requires the Mac and its local node state |

Settings confirmed by Brendan on 2026-12-25

## Why

- Brendan supplied 50 unique Reddit accounts on December 25 and asked for 100 slots. Including 12 earlier accounts outside that file, the requested pool contains 62 unique identities.
- The local Scarlett node has 21 ready Reddit accounts, with live Reddit reads in flight. Its `accounts list` shows no duplicate usernames.
- The current node source at `accounts.go:24` sets `maxProviderAccounts = 32`. The same source enforces 32 simultaneous jobs per provider in `account_pool.go` and `internal/config/config.go`, and the desktop preference layer enforces the same ceiling.
- Brendan authorized 100 slots. Connecting all 62 requested accounts is blocked after 32 until a new signed release is installed.
- Three supplied accounts (`r18`, `r21` and `r23`) connected successfully on December 25 using persistent isolated Chrome profiles. Scarlett's CLI exposes this interactive browser flow only for X, so the working Reddit path currently depends on a local helper.

## What exists

- `teslashibe/scarlett-node` is public and the current GitHub token has admin, maintain, read and write permissions. Its default branch is `main`.
- The local checkout `/Users/brendanplayford/teslashibe/scarlett-node` is on `main`, 385 commits behind its remote, with an untracked `.claude/` directory. Do not discard or overwrite it.
- Current source constants include `maxProviderAccounts = 32`, `maxAccountsBytes = 65536`, `desktopXConcurrencyMax = 32`, `MAX_X_CONCURRENCY = 32`, and Reddit concurrency validation against 32.
- The desktop node is running with 21 ready Reddit accounts and live jobs. Its throughput preference already requests 32 simultaneous X/Reddit jobs.
- Forty-one supplied Reddit identities still need sign-in. Their current browser sessions are not part of this source change.
- `third_party/social-login/src/runtime/legacy.js` already opens persistent Reddit profiles, preserves ordinary Reddit browser behavior, and harvests authenticated `token_v2` plus `reddit_session` cookies. `internal/worker/reddit_session.go` already validates `/api/v1/me` through the sticky proxy before saving. The missing integration is a Reddit account-login command and desktop entry point; see `docs/investigations/2026-12-25-reddit-browser-login.md`.

## Goal

A signed node release accepts at least 100 Reddit accounts and up to 100 simultaneous Reddit jobs. After the desktop node updates, Brendan can connect all 62 supplied identities without hitting the old registry or configuration ceilings, and can start or resume a selected login batch that completes each account before advancing, while current Reddit reads continue normally

## Decomposed tickets

### Epic: Allow 100 Reddit accounts and preserve browser sign-in (teslashibe/scarlett-node#140)

Done when the release accepts 100 Reddit accounts, exposes persistent-browser Reddit login and resumable sequential batches, preserves every other provider limit, passes its tests, and the signed desktop update is available

### 1. Raise Reddit account and concurrency limits to 100 (#141)

#### Goal

Increase Reddit-only registry, service-health and job-concurrency ceilings from 32 to 100 throughout the headless and desktop node. Update focused tests and user-facing documentation to match

#### User stories

- As Brendan, I want one Scarlett node to hold all 62 of my Reddit accounts, so that I do not need another node.
- As a node operator, I want X, Codex and web limits to stay unchanged, so that increasing Reddit capacity does not change other workloads.

#### Acceptance criteria

- [ ] Unit tests prove Reddit accounts 33 through 100 can be registered, listed, pooled and used with one job per identity.
- [ ] Tests prove account 101 and duplicate Reddit identities are still rejected without replacing an existing session.
- [ ] `SCARLETT_REDDIT_CONCURRENCY=100` is accepted and `101` is rejected in headless and desktop configuration.
- [ ] Existing X, Codex, web, per-account concurrency, proxy and session validation remains at its previous limits and passes existing tests.
- [ ] Registry and health serialization is tested at 100 accounts; byte-size limits are raised only if necessary for those payloads.
- [ ] Documentation consistently describes Reddit's new 100-account and 100-job limits without changing X limits.
- [ ] The signed release is merged and published through the release helper. The supervisor then updates the desktop node and reports `reddit_read` ready with the connected-account count.

#### File tree and naming

```
teslashibe/scarlett-node/
├── accounts.go                    (changed: Reddit registry ceiling)
├── account_pool.go                (changed: Reddit health/job ceiling)
├── internal/config/config.go      (changed: Reddit concurrency validation)
├── desktop_preferences.go         (changed: Reddit desktop ceiling)
├── desktop/src/model.ts           (changed: Reddit UI ceiling)
├── desktop/src-tauri/src/preferences.rs (changed: Reddit desktop ceiling)
├── *_test.go                      (changed: focused boundary tests)
├── desktop/src-tauri/src/*_test.rs (changed if present)
├── README.md                      (changed: Reddit limits)
├── packaging/node.env.example     (changed: Reddit limit example)
└── desktop/README.md              (changed: Reddit desktop limits)
```

Keep provider-specific constants separate. Do not raise X, Codex or web limits. Do not change session schemas, identity files, proxy routing, coordinator contracts or release-helper code. Preserve unrelated dirty files in the local checkout.

#### Tech spec

Introduce a Reddit-specific account ceiling of 100 and a Reddit-specific job ceiling of 100 wherever the current provider-wide value of 32 is enforced. Retain 32 for X and other existing services. Keep per-account concurrency at 1 for these Reddit identities. Update serialization bounds only enough to support the larger Reddit registry and health payloads. Add tests at 32, 33, 100 and 101, plus duplicate identity and existing-session preservation cases. No migration is needed because existing account files retain their format

### 2. Expose persistent-browser Reddit sign-in through accounts (#142)

#### Goal

Add `accounts login-reddit <id>` and a desktop Reddit sign-in action using the existing persistent Reddit browser recipe. Harvest authenticated Reddit cookies through the same sticky proxy and register the identity only after `/api/v1/me` verification. Let the CLI and desktop start or resume a selected batch of at most 100 account IDs, processed strictly one at a time through this same flow with per-account status

#### User stories

- As Brendan, I want to sign in to my Reddit accounts through Scarlett itself, so that the working browser flow survives updates.
- As a node operator, I want a Reddit challenge to remain in the same visible browser, so that I can finish it without losing the profile or session.
- As Brendan, I want to start or resume a selected Reddit login batch whose accounts are imported one at a time, so that I can add the remaining accounts without parallel browsers or repeated manual commands.

#### Acceptance criteria

- [ ] `scarlett-node accounts login-reddit <id>` opens a dedicated persistent Chrome profile through the identity's sticky Webshare proxy and supports username/password sign-in in the visible browser.
- [ ] The browser uses the Reddit recipe, not X's automation-flag behavior. It does not load CapSolver for Reddit.
- [ ] A completed challenge can be continued or harvested in the same profile; a failed attempt does not overwrite an existing session or register a different Reddit identity.
- [ ] The node requires authenticated `token_v2`, `reddit_session` and `csrf_token`, then calls `/api/v1/me` through the sticky proxy before registering the account with concurrency 1.
- [ ] No password, cookie, token or proxy URL appears in argv, logs or output. Session files and profiles remain private (`0600`/`0700`).
- [ ] Unit tests cover Reddit login, challenge continuation/harvest, wrong identity, duplicate identity, cancellation, browser closure and existing-session preservation.
- [ ] The CLI and desktop can start and resume a selected batch of up to 100 Reddit account IDs and show each ID as pending, waiting for challenge, successful or failed. No new global setting controls the batch.
- [ ] A batch uses only the existing persistent-browser Reddit login flow, with one visible browser at a time and each account's own sticky proxy and profile. It never runs Reddit browser logins in parallel, shares profiles, bypasses a CAPTCHA or bulk-overwrites existing sessions.
- [ ] The batch stops on the current account's challenge until it is completed, then saves, verifies and imports that account before advancing. It does not advance past an account that has not imported successfully.
- [ ] Batch progress is resumable and idempotent across repeated requests and node restarts. Completed IDs are skipped, repeated start or resume requests do not duplicate work, and existing sessions are preserved.
- [ ] Unit tests cover batch ordering, the 100-account bound, challenge pause and completion, restart and repeated-request resume, per-account status, duplicate IDs, cancellation and existing-session preservation.
- [ ] Existing X-login issues #112 and #116 remain open unless independently fixed. No regression to X login, proxy forwarding or DevTools privacy.
- [ ] The signed desktop UI offers Reddit sign-in and reports ready capacity only after successful import.
- [ ] After the update, Brendan or the supervisor connects one supplied identity through the new node flow and verifies a live Reddit read.

#### File tree and naming

```
teslashibe/scarlett-node/
├── accounts.go                         (changed: login-reddit command)
├── reddit_login.go                    (new: Reddit browser login integration)
├── reddit_login_test.go               (new: identity and lifecycle tests)
├── reddit_login_batch.go              (new: bounded sequential login batches)
├── reddit_login_batch_test.go         (new: batch ordering and resume tests)
├── xloginruntime/                     (changed only where shared runtime needs Reddit support)
├── desktop/src/                       (changed: Reddit sign-in UI)
├── desktop/src-tauri/src/             (changed: Reddit sign-in command)
├── third_party/social-login/          (changed only if the existing Reddit recipe lacks a required lifecycle hook)
├── README.md                          (changed: Reddit browser login usage)
└── desktop/README.md                  (changed: Reddit sign-in instructions)
```

Reuse the existing Reddit harvest and private session schema. Preserve all X-login code and its pending security work. Do not use the direct `reddit-go` reCAPTCHA-token path for this issue.

#### Tech spec

Adapt the X browser-login lifecycle to Reddit: start a visible persistent profile, accept credentials through protected input, allow a person to complete Reddit's challenge in that same window, harvest only authenticated Reddit cookies, and pass the resulting session through the existing sticky-proxy identity verification and atomic account-registration path. Keep the profile keyed by account ID so a retry resumes rather than starting cold. Do not return cookies or proxy credentials to the UI or logs

Build the batch endpoint on that single-account lifecycle, with no parallel worker path. Accept only an explicit selection of at most 100 account IDs. Persist the selection and each account's pending, challenge, success or failure state in private node-owned storage so a restart or repeated resume continues with the first incomplete ID. Skip completed IDs, preserve every existing session, and keep each account's sticky proxy and profile. Pause on a challenge or unsuccessful import until that account completes, then advance to the next ID. Expose batch start, resume and per-account state through both the CLI and desktop without adding a global setting

## Ship order

| Step | Issue | Depends on | Can run beside | Ships via |
|---|---|---|---|---|
| 1 | #141 Raise Reddit account and concurrency limits to 100 | none | none | PR by `scarlett-reddit-100-slots-20261225` through the release helper |
| 2 | #142 Expose persistent-browser Reddit sign-in through accounts | none | none | PR by `scarlett-reddit-100-slots-20261225` through the release helper |

## Decisions

| # | Question | Suggestion | Reason |
|---|---|---|---|
| D1 | Raise X, Codex and web limits too? | No | Brendan requested Reddit capacity; keeping other services unchanged limits risk |
| D2 | Change the account schema or migrate files? | No | Existing sessions remain valid; private batch progress needs no account migration |
| D3 | Connect accounts before the signed update? | Only up to the current 32-account ceiling | Accounts 33 through 62 require the new release |
| D4 | Automate Reddit challenge solving? | No | Challenges are completed in the visible browser window |

## Out of scope

- Reddit sign-ins performed by this job, CAPTCHA solving, proxy credential rotation or account creation
- Parallel Reddit browser logins, shared login profiles, automatic CAPTCHA bypass, unselected batches or bulk session overwrite
- Changes to X accounts, web concurrency or Codex capacity
- A second Scarlett node or any production S'more configuration
- Editing `teslashibe/smore-agents`, `k8s-control` or `capybara-camp`
- Deleting, renaming or replacing the existing 21 Reddit sessions
