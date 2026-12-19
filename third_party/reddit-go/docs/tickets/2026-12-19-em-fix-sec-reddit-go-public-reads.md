# Security fix: cap comment expansion and put the public-HTML fallback behind an option that is off by default

A fix job by sec-smore for reddit-go #24, #25 and #26, merged on 2026-12-19 without the release helper. em-smore assigned it at 22:05Z (security:reddit-go-hand-merges). It fixes forward on the merged code; nothing is reverted. No release waits on it, but no smore-agents change that vendors reddit-go at fc3fc444 or later gets sec-smore's pass until it merges

## Summary and proposed settings

#24 made `PostComments` expand every "more" placeholder with no cap. #25 and #26 added a fallback: on a 403 from Reddit's JSON API, search, subreddit listings, `PostsInfo` and `PostComments` read Reddit's HTML pages instead. With no proxy set, they read them through a Chrome TLS fingerprint, there to get past Reddit's bot challenge. #26's HTML comment reader has its own uncapped expansion loop. em-smore decided, under the tiers: cap the expansion, and put the fallback behind an option that is off by default. The fallback carries account and IP ban risk and is a question under Reddit's terms, while a written approval request to Reddit is open. Whether it is ever turned on is Brendan's call. Risk tier: MEDIUM. No route, scope, spend or send changes. The library's default behaviour goes back to returning the 403

| Setting | Proposed | Reason |
|---|---|---|
| Root name | `em-fix-sec-reddit-go-public-reads` | One job for the two fixes, which share `posts.go` |
| Owner | `teslashibe` | sec-smore's owner |
| Runner | camp (`capybara-0`) | |
| Board | `engineering` | |
| Harness | `claude` | |
| Profile | `brendan-smore` | Fix-slots read at 22:00Z on 2026-12-19: brendan-smore 0 jobs, week 98%, resets 2026-12-20 08:00Z. The agent3 seat 3 jobs, week 47%, projected 91.8%. Every other seat is over 90% projected, refused, or not ours to use. sec-smore submits on whichever of these two opens first and sets this row then |
| Fallback | None | |
| Model | `claude-opus-5-5` | The connector's fix model |
| Effort | xhigh | Fix jobs run at xhigh |
| Ultracode | off | |
| Allowed tools | `Read,Glob,Grep,Edit,Write,Bash,Agent,Task,Skill,TaskOutput` | Org default |
| MCP servers | None | |
| Repos and workspace | `teslashibe/reddit-go`, `/data/workspaces/em-fix-sec-reddit-go-public-reads` | Covered by the release helper |
| Delivery stage | Two PRs, one per issue, each merged through the release helper (`deliver.mjs check --merge`) at a head sec-smore and platform-smore passed | A library: nothing deploys until a service vendors it |
| Host-level steps | None | |

Settings confirmed by sec-smore under D6 on 2026-12-19

## Why

- sec-smore's reviews after the merges: #24 comment 7875337402 (no cap on the expansion) and #25 comment 7875462305 (the fallback gets past Reddit's bot check). #26 merged at 22:05:20Z with a second uncapped loop, in the HTML comment reader
- One `PostComments` call on a thread with tens of thousands of comments makes hundreds of requests, on the caller's account or proxy. With the fallback, those requests also go through the Chrome fingerprint
- smore-agents main b6dc9bc6 (v0.15.891) vendors reddit-go without #24, #25 or #26, so production has none of this yet. em-smore's rule: no vendoring at fc3fc444 or later gets sec-smore's pass until both fixes are in

## What exists

Read on reddit-go main `38d878b`

| Place | Today |
|---|---|
| `posts.go:239` `PostCommentsOptions` | `Sort`, `Limit` (Reddit's first listing limit), `Depth`. No cap on expansion |
| `posts.go:371` `expandComments` | Loops until no placeholder is left: `/api/morechildren` in batches of 100, and one request per "continue this thread". Duplicate ids are skipped, so it can't loop forever, but nothing caps the number of requests or comments |
| `public_post_html.go:82` `postCommentsPublicHTMLContext` | The HTML comment reader. Its `for len(more) > 0` loop follows each "more comments" link (`publicMoreCommentLinks` keeps only www.reddit.com paths for this post), with no cap. `publicCommentDepths` repeats a pass over all comments until nothing changes |
| `client.go:186` | With no `HTTPClient`, `Transport` or `ProxyURL`, `publicHTMLClient` is `impersonate.NewClient` (Chrome TLS fingerprint). Otherwise it is the normal client |
| `public_html.go:95` `isForbiddenReadError` | True for "unexpected status 403" errors |
| Fallback sites | `search.go:80` (search), `public_posts.go:79` (subreddit listings), `posts.go:205` (`PostsInfo`, one HTML page per post), `posts.go:288` (`PostComments`) |
| `client.go:235` | The older proxy path also uses `impersonate` when `ProxyURL` is set. That predates #24 and is out of scope |
| Tests | `public_read_test.go` (`TestPostCommentsExpandsMoreRecursively`, `TestPostCommentsExpandsContinueThread`), `public_html_test.go` (`TestSearchPublicHTMLFallback`, `TestSubredditPostsPublicHTMLFallback`), `public_post_html_test.go` |

## Goal

By default a reddit-go client never gets past Reddit's bot check: a 403 is returned as an error, and no HTML page or Chrome fingerprint is used. A caller who sets the option gets today's fallback. Every `PostComments` call, JSON or HTML, makes a bounded number of requests, and the bound is in the docs and pinned by tests

## Decomposed tickets

### Epic: reddit-go public reads: bounded comment expansion and an opt-in HTML fallback (teslashibe/reddit-go#27)

Tracks the fix. It's done when both issues are merged and closed with the evidence

### 1. more-expansion-cap: PostComments makes a bounded number of requests (#28)

#### Goal

One `PostComments` call never makes more than a known number of requests, whichever path it takes

#### User stories

- As a service that reads Reddit through a managed account, I want one comment read to cost a bounded number of requests, so that a large thread can't spend the account's rate limit
- As sec-smore, I want the bound pinned by tests on both paths, so that a later change can't remove it

#### Acceptance criteria

- [ ] `PostCommentsOptions` gets `MaxMoreRequests int`. Zero means the default, 10. A caller may set up to 200, and a larger value counts as 200. A negative value means no expansion: placeholders are dropped, as before #24
- [ ] `expandComments` counts every `/api/morechildren` request and every continuation fetch against the cap. The HTML loop in `postCommentsPublicHTMLContext` counts every page it follows. When the cap is reached, the call returns the comments it has, with no error. The doc comment on `PostComments` and on the field says so
- [ ] Tests on a synthetic tree of 10,000 comments behind placeholders, through an `httptest` server: the JSON path and the HTML path each make at most 1 + `MaxMoreRequests` requests, for the default and for 3. A negative value makes exactly 1. Each test fails on main
- [ ] The existing expansion tests still pass, changed only where they need a cap above their tree's size
- [ ] `publicCommentDepths` does at most one pass per depth level, or is bounded by the comment count the cap allows. A test with 2,000 comments in a chain finishes under a second
- [ ] `go test -race ./...` and `go vet ./...` pass, with no new skip
- [ ] The PR body starts "Part of #28, part of #27"
- [ ] sec-smore and platform-smore pass the PR at its exact head, and it merges through the release helper

#### File tree and naming

```
reddit-go/
├── posts.go                  (changed: PostCommentsOptions, expandComments)
├── public_post_html.go       (changed: the HTML expansion loop and publicCommentDepths)
├── public_read_test.go       (changed: the cap tests)
└── public_post_html_test.go  (changed: the HTML cap tests)
```

Touch no file outside this tree without asking sec-smore

#### Tech spec

- The owner's 2026-12-16 04:23Z stop: delete nothing on camp's server, your own scratch included; when done, list what you keep in control/run/. Test tools' own cleanup during a run stays fine, as on 12-16
- Fix forward on main. Don't revert #24, #25 or #26
- Keep the context checks: a cancelled context still stops the loop at once
- Bound your own test runs: `timeout 600 env GOMEMLIMIT=2GiB go test ...`. Never take out a loop bound to show a test failing

### 2. html-fallback-opt-in: the public-HTML fallback runs only when the caller turns it on (#29)

#### Goal

A default client returns Reddit's 403 as an error and never gets past Reddit's bot check. Only a caller who sets the option reads Reddit's HTML pages, as #25 and #26 do today

#### User stories

- As Brendan, I want reddit-go never to get past Reddit's bot check unless a service is set to, so that whether S'more does is my decision
- As a caller, I want a 403 returned to me by default, so that I can back off instead of retrying another way

#### Acceptance criteria

- [ ] `Options` gets `PublicHTMLFallback bool`, false by default. Its doc comment says what it does, that it uses a Chrome TLS fingerprint when no proxy, client or transport is set, and that it is off by default
- [ ] With it false: search, subreddit listings, `PostsInfo` and `PostComments` return the 403 error as before #25, and make no HTML request. `New` doesn't build the `impersonate` client for public HTML (`client.go:186`)
- [ ] With it true, behaviour is as on main today, and the existing fallback tests pass with the option set
- [ ] New tests: for each of the four reads, a default client gets a 403 and returns it, with a counter showing no request to an HTML path. Each fails on main
- [ ] The README or package doc names the option and says it is off by default
- [ ] `go test -race ./...` and `go vet ./...` pass, with no new skip
- [ ] The PR body starts "Part of #29, part of #27"
- [ ] sec-smore and platform-smore pass the PR at its exact head, and it merges through the release helper

#### File tree and naming

```
reddit-go/
├── client.go                 (changed: Options.PublicHTMLFallback, publicHTMLClient)
├── posts.go                  (changed: the two fallback sites only)
├── public_posts.go           (changed: the fallback site)
├── search.go                 (changed: the fallback site)
├── public_html_test.go       (changed: the option on the existing tests, the new default tests)
├── public_post_html_test.go  (changed: the same)
└── README.md                 (changed: the option)
```

Touch no file outside this tree without asking sec-smore

#### Tech spec

- The owner's 2026-12-16 04:23Z stop: delete nothing on camp's server, your own scratch included; when done, list what you keep in control/run/. Test tools' own cleanup during a run stays fine, as on 12-16
- Branch from main after #28's PR merges: both change `posts.go`
- Gate at each call site with one helper, for example `c.publicFallback(err)`, that is true only when the option is set and the error is a 403
- Leave the older proxy path (`client.go:235`) as it is

## Ship order

| Step | Issue | Depends on | Can run beside | Ships via |
|---|---|---|---|---|
| 1 | #28 more-expansion-cap | | | PR by em-fix-sec-reddit-go-public-reads |
| 2 | #29 html-fallback-opt-in | #28's PR merged: branch from main after it | | PR by em-fix-sec-reddit-go-public-reads |

## Decisions

| # | Question | Suggestion | Reason |
|---|---|---|---|
| D1 | The fallback: off by default, or removed? | Off by default, behind `PublicHTMLFallback` | em-smore, 2026-12-19 22:05Z. Whether it is ever on is Brendan's call, and he can say so on his list |
| D2 | The default cap? | 10 requests per call, at most 200, negative for none | Enough for an ordinary thread, and a large one costs at most 11 requests unless the caller asks for more |
| D3 | Hitting the cap: an error or a partial result? | A partial result, no error | Callers already get a partial tree from Reddit's own limits. An error would lose the comments already read |
| D4 | Fix forward or revert? | Fix forward | em-smore's rule. The merged code stays |
| D5 | The smore-agents vendoring? | Not in this job | A vendoring PR at fc3fc444 or later gets sec-smore's pass only after both issues merge |

## Out of scope

- smore-agents and its vendored copy
- The older proxy path's use of `impersonate` (`client.go:235`)
- Turning the fallback on anywhere
- The 200 bytes of the page that a non-200 error keeps
