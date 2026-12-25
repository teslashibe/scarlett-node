# Reddit browser sign-in works, but Scarlett does not expose it

Investigation, 2026-12-25. Status: cause confirmed. Bug ticket: `docs/tickets/2026-12-25-scarlett-reddit-100-slots.md`

## Summary

Reddit sign-in succeeds in a persistent isolated browser, while Scarlett exposes no Reddit browser-login command

Brendan needs the working browser path preserved in the signed node. Current main already has a Reddit browser recipe and session harvester; the missing link is the account CLI/desktop integration.

## Report

- Reported: Brendan asked on December 25 to review 50 supplied Reddit accounts, log in the missing accounts, raise capacity to 100 and commit the sign-in fix
- Read as: connect all 50 unique supplied identities alongside 12 existing identities without losing the working browser-login behavior
- Affected: local Scarlett node `d05c0a44-7151-4993-94a6-446ccd38ac0a`, 18 ready Reddit accounts initially, 44 supplied identities missing

## Timeline

All times UTC

| Time | What happened | Source |
|---|---|---|
| 2026-12-23 | Six supplied Reddit identities were connected through persistent isolated Chrome profiles | Node account directory timestamps and `csv-reddit-r13/Default` |
| 2026-12-25 15:05 | Node had 18 ready Reddit identities, all unique | `scarlett-node accounts list` |
| 2026-12-25 15:14–15:16 | Two temporary-profile attempts reached Reddit's `js_challenge=1` page; no session was saved | Browser helper result records |
| 2026-12-25 15:27 | First persistent-profile helper attempt failed on a missing parenthesis in its input-focus JavaScript | Shell result `sh_2adcc9bb5001efX5U8kD32zcNQ` |
| 2026-12-25 15:28 | JavaScript syntax fixed; credentials submitted successfully | `node --check` and shell `sh_2adcf2977001pQQaF1VQr0fCl8` |
| 2026-12-25 15:30 | Persistent profile with no automation flag connected `r18` (`Beneficial-Maybe9371`) | Shell `sh_2add21266001wCZAxPGwnsSmdB` and node status |
| 2026-12-25 15:31 | Persistent profile connected `r21` (`Slight-Bill554`) | Shell `sh_2add379df001vzFmnX3I37FURF` and node status |

## Scope and baseline

Four browser attempts preceded the two successful imports

| Group | Count | Window | Source |
|---|---|---|---|
| Temporary-profile or helper failures | 4 | 2026-12-25 15:14–15:28 | Local helper results |
| Persistent-profile successful imports | 2 | 2026-12-25 15:30–15:31 | Node registry and helper results |

- First seen: temporary-profile Reddit challenge on December 25; earlier persistent-profile imports were December 23
- Closest control: `r18` and `r21` through persistent isolated Chrome profiles on December 25
- Detected by: Brendan's account review request

## Code path

Read `teslashibe/scarlett-node` main, current through December 24

1. `accounts.go` lists `login-x`, `connect`, `add` and `reconnect`; there is no Reddit browser-login or Reddit browser-harvest command
2. `internal/worker/reddit_session.go` accepts username, token, cookies and sticky proxy, verifies `/api/v1/me`, and stores the verified identity
3. `third_party/social-login/src/runtime/legacy.js:684` `openPlaywrightLoginSession` uses a persistent profile keyed by `profileKey`; `:701` creates that profile under the private profile base
4. `legacy.js:1230` `harvestProfile` reads Reddit cookies and accepts only an authenticated `token_v2` plus `reddit_session`
5. `legacy.js:340–360` preserves the Reddit browser's normal behavior; the X-specific automation flag is deliberately gated away from Reddit

Other branches that can produce this outcome: `third_party/reddit-go/login.go` implements a direct username/password login requiring a reCAPTCHA token; it is separate from the persistent browser recipe.

## Hypotheses

Two implementation gaps are established

| # | Hypothesis | What it would look like | Evidence | Status |
|---|---|---|---|---|
| H1 | The node lacks a Reddit browser-login command | Cookie import exists but interactive login is X-only | `accounts.go` usage and `x_login.go`; Reddit harvest exists only inside vendored social-login | Confirmed |
| H2 | Temporary Chrome profiles trigger Reddit anti-bot behavior | Temporary profiles receive `js_challenge=1`; persistent profiles import | Two temporary failures against two persistent successes | Open |
| H3 | The helper's JavaScript prevented credential entry | `SyntaxError: Unexpected token ')'` before fill | Exact shell traceback and subsequent syntax test | Confirmed |
| H4 | Reddit credentials or proxy are invalid | Correct credentials would fail in every browser profile | Same supplied accounts connect through persistent profiles | Ruled out |
| H5 | CapSolver is required for this flow | The persistent browser would need an external solver | No solver was used for `r18` or `r21`; vendored code has a separate native persistent-profile recipe | Ruled out |

## Reproduction

No additional live sign-in was used for this report

| Scenario | Result | Time | Log lines that explain it |
|---|---|---|---|
| Control: persistent isolated Chrome profile, ordinary automation behavior | `r18`, then `r21` connected and ready | 15:30–15:31 | `session_saved_connecting`, `connected` |
| Candidate: temporary isolated Chrome profile | Reddit `js_challenge=1`, no login session | 15:14–15:16 | `captcha_required`, then `timeout` with challenge URL |
| Candidate: malformed input-focus JavaScript | No credentials entered | 15:27 | `SyntaxError: Unexpected token ')'` |

How to rerun: browser helper and result files are under `/private/var/folders/1t/8d99q_hs26vbpg_0kwfyk_t40000gn/T/opencode/reddit-login-batch/`; the corrected JavaScript was checked with `node --check`.

## Root cause

The permanent-path gap is confirmed: Scarlett never wires its existing Reddit browser recipe into `accounts`

The node can already persist a Reddit profile and harvest authenticated Reddit cookies through its vendored social-login runtime. Only X has a public interactive account-login flow. The successful helper follows the same persistent-profile and sticky-proxy model as the vendored Reddit harvest. Whether temporary profiles alone explain Reddit's challenge is not established; browser automation timing and Reddit risk decisions may also contribute.

## Next test

The signed node must reproduce the persistent Reddit login and harvest path itself

| Order | Step | Who | Separates | Cost |
|---|---|---|---|---|
| 1 | Add a Reddit browser login/harvest fixture using the existing social-login runtime and a synthetic Reddit session | Scarlett implementation job | Node integration works without using a real supplied account | One focused test |
| 2 | Connect one supplied identity through `accounts login-reddit` after the signed update | Brendan or supervisor | End-to-end desktop path matches the successful helper | One account |

## Not verified

- The exact December 23 operator commands and browser flags were not retained in the local node or onboarding logs.
- Reddit's internal reason for challenging the temporary profile is not visible.
- `r13` has not completed its challenge and is not connected.
- Whether every remaining supplied account is valid is unknown until its own login completes.

## Access used

- Read-only GitHub API against `teslashibe/scarlett-node` main, including account CLI, Reddit session validation, social-login browser runtime and existing X-login issues #112 and #116.
- Local Scarlett `status` and `accounts list`; account counts and readiness only.
- Local helper logs and browser-profile metadata. No cookies, passwords or tokens were printed.
- No production Kubernetes, Camp state, external messages or repository writes were used for this investigation.
