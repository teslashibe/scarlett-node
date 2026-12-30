# Verifier API v2 for web jobs (large pages)

This is the contract between the Scarlett verifier (`scarlett-prover verifier`),
the app that registers and reads web jobs, and the node's `scarlett-prover
relay-web`. It covers what the large-pages release (verifier with node 0.1.13)
changed for `web.fetch` jobs. X and Reddit sessions, receipts and limits run over
keyed relay (`x-relay-v1` and `reddit-relay-v1`). Fixtures are in `api/fixtures/verifier/`; the prover tests read them,
so a change here that the code does not make fails the build.

Pre-launch rule: these shapes replace the old ones directly. There is no
compatibility mode. Release order is app, then verifier, then node.

Node 0.1.17 adds, with this verifier: revocation (section 10), the event
feed (11), relay transport 2 with kept connections, PING/PONG and capped
waiting connections (12), the `relay-web` pre-dial (13) and the
`scarlett-prover serve` daemon (14).

## 1. The page ceiling

| Name | Value | Meaning |
|---|---|---|
| `PAGE_MAX` | 67,108,864 B (64 MiB) | A web payload's `max_response_bytes`, which must equal it under `web-relay-v1` and `web-browser-v1`. It caps the final hop's **entity** bytes: de-chunked, still content-encoded. |
| `max_wire` | 68,222,976 B = `PAGE_MAX` + `MAX_HEAD` (65,536) + `PAGE_MAX`/64 | Every decrypted byte of one hop up to completion: heads (interim heads too), chunk framing, trailers and the entity. Derived, never on the wire. Chunks of 1 KiB or larger always fit. |
| `web_json_bound(r)` | (r + 1) × 98,798 + 65,536; **658,324** B at r = 5 | The most a web receipt's JSON can hold. 98,798 = base64(`MAX_HEAD`) + 2 × `MAX_URL` + `MAX_COOKIE` + 3 × `MAX_COOKIE_PAIRS` + 3 KiB. |
| `web_reservation` | `web_json_bound(5)` + `PAGE_MAX` = **67,767,188** B | What an unresolved web receipt is charged. Never clamped by `max_record_bytes`. |

A Content-Length above `PAGE_MAX` is refused at the head, before any body byte
is relayed. An entity that passes `PAGE_MAX` by one byte, or a hop that passes
`max_wire`, is refused as `page_too_large`.

## 2. Environment

New variables, validated at startup (the verifier refuses to start otherwise):

| Variable | Default | Range | Rule |
|---|---|---|---|
| `SCARLETT_VERIFIER_MAX_WEB_BYTES` | 201,326,592 | 67,767,188 to 1,099,511,627,776 | `MAX_WEB_BYTES + MAX_RECORD_BYTES <= MAX_TOTAL_BYTES`, so one full X or Reddit receipt always fits beside the web pool |
| `SCARLETT_VERIFIER_WEB_CONCURRENCY` | 48 | 1 to 240 | `WEB_CONCURRENCY <= CONCURRENCY - 16`, so X and Reddit always keep 16 session slots |

Connections waiting for a token are capped by
`SCARLETT_VERIFIER_PRE_TOKEN_LIMIT` and `SCARLETT_VERIFIER_PRE_TOKEN_PER_ADDRESS`
(section 12.3).

Unchanged: `SCARLETT_VERIFIER_MAX_RECORDS` (1024), `SCARLETT_VERIFIER_MAX_RECORD_BYTES`
(67,108,864, at most that), `SCARLETT_VERIFIER_MAX_TOTAL_BYTES` (268,435,456),
`SCARLETT_VERIFIER_CONCURRENCY` (64). The defaults (256 MiB total, 64 MiB record,
192 MiB web) hold two web reservations, enough for fixtures. Production: total
34,359,738,368 (32 GiB), web 25,769,803,776 (24 GiB, 380 web reservations), an
8 GiB X/Reddit floor, web concurrency 48.

## 3. Store accounting

Files in `SCARLETT_VERIFIER_STATE_DIR` (0700): `<name>.json` receipts, and for a
web job whose final hop was verified, `<name>.body`, the entity bytes (0600).
`<name>` is the hex SHA-256 of `<job_id>\n<attempt>`. A body is written as
`<name>.body.partial`, fsynced, renamed and the directory fsynced before the
receipt that says `body_stored: true` is committed.

- A receipt is charged `max(reservation, JSON size)` while unresolved and its JSON
  size once resolved; a stored, unreleased body is charged its size on top.
  `storage.reserved_bytes` is the sum of these charges, and a registration fits
  while it plus the new reservation stays within `max_total_bytes`.
- The **web pool** is the part of those charges that belongs to web receipts
  (their charges and their bodies). A web registration also needs the pool plus
  `web_reservation` to stay within `max_web_bytes`. X and Reddit registrations
  check the total only, and the pool rule above means web can never use the
  last X/Reddit receipt's room.
- `GET /v1/capacity`'s `storage.can_register` keeps its meaning: one more
  worst-case X or Reddit receipt fits.

At startup the verifier:

- deletes every `.body.partial` and every `.body` that no receipt holds as
  stored and unreleased (a crash after the rename and before the receipt
  commit, or after a release and before the unlink);
- refuses to start when a receipt says a body is stored and unreleased but its
  `.body` is missing, not a private regular file, or not `body_bytes` long
  (the bytes are not re-hashed; the app checks the SHA-256 on every read);
- refuses to start on any receipt whose hops hold `body_base64` (a receipt from
  before this release). There is no conversion: pause web and let old web
  receipts age out first (`deploy-verifier.py` checks this).

## 4. Registration: `POST /v1/sessions`

Unchanged request shape (`register-web.json`). A web payload is refused with
`400` unless `max_response_bytes` is 67,108,864. Capacity refusals are `503`:
`{"error":"verifier session capacity reached"}` (records or total) or
`{"error":"verifier web capacity reached"}` (the web pool). The registration
JSON and the `201 {"token":"…","durable":true}` answer are unchanged.

## 5. Receipt: `GET /v1/sessions/{job_id}/{attempt}`

A web receipt (`status: "web_read"`) changes as follows (fixtures
`session-web-complete.json`, `session-web-released.json`,
`session-web-rejected.json`):

- Each hop drops `body_base64` and has `body_stored` (boolean), true exactly on
  the final hop of a complete chain. `body_bytes` (entity bytes, at most
  `PAGE_MAX`) and `body_sha256` stay on every hop: a followable redirect's body
  is hashed and counted but not kept. `received_bytes` is at most `max_wire`.
  A hop has 21 fields under `web-relay-v1`, plus the three node fields under
  `web-browser-v1`.
- `body_released_at_ms` (integer or `null`): when the body file was released by
  `DELETE …/body`. Set only on a complete receipt.
- `attestation` (object, present on complete `web_read` receipts, omitted while incomplete or rejected):
  Ed25519 receipt attestation signed by the verifier (`type: "scarlett-verifier-receipt/1"`); see section 15.
- `rejection` (object or `null`): present exactly when `rejections` is not
  empty, with the same reason:
  `{"reason":"page_too_large","received_bytes":67174401,"entity_bytes":67108865,"declared_bytes":null}`.
  `received_bytes` and `entity_bytes` are what the failed hop had taken when it
  ended (0 when unknown, as for `execution_uncertain` after a restart);
  `declared_bytes` is the final head's Content-Length, else `null`. The counts
  are lower bounds of the page's size.
- `rejections` keeps its shape (at most one reason string). The reasons are
  `tls_failed`, `request_rejected`, `page_too_large` (was `response_too_large`),
  `response_invalid`, `server_closed`, `session_timeout`, `execution_uncertain`
  and `proof_rejected`.

Followability is decided once, when the final head arrives: a 301, 302, 303,
307 or 308 whose `Location` headers are all equal, UTF-8 and resolve to a
canonical public https URL is followable unless the hop is the last allowed
one (`index == max_redirects`). A followable redirect's body is discarded;
every other final response, including a refused or conflicting `Location` and
a redirect on the last allowed hop, is stored. `location` and
`location_refused` keep their meaning.

## 6. Body: `GET` and `DELETE /v1/sessions/{job_id}/{attempt}/body`

Key auth as for every route. The verifier never holds its session lock across
body I/O.

```
GET /v1/sessions/{job_id}/{attempt}/body
Authorization: Bearer <SCARLETT_VERIFIER_KEY>
Range: bytes=0-1048575                       (optional; one range: a-b or a-)

200 OK                                       (no Range)
Content-Type: application/octet-stream
Content-Length: 20
Accept-Ranges: bytes
X-Body-SHA256: f79a78801899fadb98daab6170721698cda95a2b79a35693b5bee908a15f55d1
X-Body-Bytes: 20

206 Partial Content                          (Range)
Content-Range: bytes 0-9/20
Content-Length: 10
(plus the headers above)
```

| Status | Body | When |
|---|---|---|
| 404 | `{"error":"unknown session"}` | no such receipt |
| 404 | `{"error":"no body"}` | the receipt has no stored body: not web, not complete, rejected, or its final hop was never stored |
| 410 | `{"error":"body released"}` | released by `DELETE`, or the receipt was purged (10 minutes after expiry) while this verifier process ran |
| 416 | `{"error":"invalid range"}` and `Content-Range: bytes */N` | a Range that is malformed, has more than one range, or starts at or past N |
| 401, 503 | as on every route | |

`X-Body-SHA256` and `X-Body-Bytes` equal the final hop's `body_sha256` and
`body_bytes`. The app hashes what it reads and treats any difference as a
receipt error. `fixtures/verifier/body-1.bin` is the body of
`session-web-complete.json`.

```
DELETE /v1/sessions/{job_id}/{attempt}/body
→ 204                     released now, released before, or purged while running
→ 404 {"error":"no body"} the receipt never stored a body
→ 404 {"error":"unknown session"}
```

`DELETE` commits `body_released_at_ms` in the receipt first and then unlinks
the file, so a crash in between leaves an orphan file that the next start
deletes. The app calls it after its verified-state commit or a terminal
failure. Purge removes a receipt and its body file 10 minutes after expiry
whether or not it was released.

## 7. Capacity: `GET /v1/capacity`

`capacity.json`. Unchanged fields keep their meaning. New:

- `storage.limits.max_web_bytes` and `limits.max_web_bytes`;
- `storage.body_files`, `storage.body_bytes`: stored, unreleased body files;
- `web`: `can_register` (a web registration fits the pool and the total),
  `reserved_bytes` (web receipt charges without bodies), `body_files`,
  `body_bytes`, `max_bytes` (`max_web_bytes`), `concurrency`
  (`SCARLETT_VERIFIER_WEB_CONCURRENCY`), `active_sessions` (web sessions holding
  a slot now) and `busy_refusals` (sessions turned away as `verifier_busy` since
  start). Pool use is `reserved_bytes + body_bytes`.

Without a state directory (`durable: false`, tests only) `storage` stays `null`
and `web` reports zero bytes.

## 8. Relay sessions (verifier and `relay-web`)

### 8.1 Web session slots
After the token line identifies a web job whose next hop may run, the session
takes one of `SCARLETT_VERIFIER_WEB_CONCURRENCY` web slots. When none is free
the verifier sends one `FAILED` frame `{"reason":"verifier_busy"}`
(`relay-failed-busy.json`) and closes. Nothing is spent: the token, the
session count and the receipt are unchanged, and the connection slot is
released at once. X and Reddit sessions never take a web slot.

### 8.2 Hop timing
All limits end the hop as `session_timeout` and are enforced inside the
session, so a sealed request is always opened for the node first:

- the hop runs at most `min(280 s, session limit, receipt expiry - now)`;
- **time to first byte** 60 s, from the sealed request's release (MATERIAL) to
  the first decrypted response byte;
- **idle** 20 s: after the first response byte, 20 s with no bytes from the
  target;
- **throughput floor**: from 30 s after the first response byte, fewer than
  1,966,080 bytes (64 KiB/s) from the target over the trailing 30 s. A trickle
  origin fails within about 35 s of its first byte; a page that finishes within
  30 s is never affected.

The log line names the limit (`hop_limit`, `ttfb_timeout`, `idle_timeout`,
`throughput_floor`); the receipt says `session_timeout`.

### 8.3 FAILED frame
New frame kind **26** (`FAILED`), verifier to node, JSON of at most 256 bytes:
`{"reason":"<reason>"}` with a reason from section 5 or `verifier_busy`. A web
hop that fails after the token was accepted gets one `FAILED` after the
rejection is committed (and after `OPENING`, when a request was sealed), then
the connection closes. A node that receives `FAILED` before `OPENING` for a
request it sent cannot check what was sealed. It reports the hop
`execution_uncertain` (helper error `verifier did not open this node's request
record`) and counts it toward a relay rest, as for any session that ends that
way; only an opening that fails the node's check is relay misuse.

`relay-web` maps the reason to its stderr class
(`SCARLETT_WEB_ERROR=<class>`): `verifier_busy` → `verifier_busy` (the node
repeats the hop within its budget), `page_too_large` → `page_too_large`, any
other → `fetch_failed`. The full class set is `connect_failed`,
`proxy_failed`, `fetch_failed`, `page_too_large` and `verifier_busy`.

### 8.4 `relay-web` input
`timeout_ms` is 1000 to 280000. The node passes
`min(280 s, lease deadline - 10 s - now)`.

## 9. Logs
`verifier: job <id> proved web hop <n> (HTTP <status>, <entity bytes> bytes, <ms> ms)`;
failures `verifier: job <id> web hop <n> failed: <reason>` with the timing
limit in parentheses for `session_timeout`; `verifier: job <id> web session
refused: verifier_busy`. Never the URL, host or page content.

## 10. Revocation: `DELETE /v1/sessions/{job_id}/{attempt}`

Added with node 0.1.17. Key auth as for every route. The app revokes a
registration whose token must never be presented: a hedge loser that
registered before another node's accept won, or an attempt it supersedes.
Sessions are keyed by attempt, so revoking one attempt never touches another
attempt of the same job.

```
DELETE /v1/sessions/{job_id}/{attempt}
Authorization: Bearer <SCARLETT_VERIFIER_KEY>

204 No Content                               revoked now, or nothing left to revoke
404 {"error":"unknown session"}              no such receipt (never registered, or purged)
409 {"error":"session in flight"}            a hop or proof is running under it now
409 {"error":"session complete"}             it holds its result: a complete web chain
                                             or a complete X/Reddit read
401, 503                                     as on every route
```

Fixtures: `revoke-unknown.json`, `revoke-in-flight.json`,
`revoke-complete.json`; a 204 has no body.

A revocation, under the verifier's session lock:

- removes the token, so presenting it is refused as for any unknown token,
  and nothing reaches a target;
- expires the receipt now (`expires_at_ms` becomes the revocation time), so it
  is resolved: a web receipt stops being charged `web_reservation` and is
  charged its JSON size only, and the web pool can take another page at once;
- keeps whatever the receipt verified or rejected. `GET` reads a revoked
  receipt as an expired one (`"status":"expired"` when it never ran), and it
  is purged with the usual retention after its new expiry;
- is committed before the 204. If the commit fails the answer is 503 and the
  verifier stops, as for any state it could not write; nothing was
  acknowledged.

It is idempotent: revoking a revoked, expired or rejected session again is a
204 that changes nothing. A revoked attempt cannot be registered again
(`409 session already exists for this attempt`). A 409 means the session's
outcome is the caller's: an in-flight hop ends with its own commit (complete
or rejected) within its timing limits, and a complete page is ingested and
released with `DELETE …/body` as before.

The Caddy control route already passes `/v1/sessions/*` with any method.
Logs: `verifier: job <id> session revoked`.

## 11. Event feed: `GET /v1/events`

Added with node 0.1.17 (design C2). Key auth as for every route; the Caddy
control route must pass `/v1/events`. The app long-polls it to learn that a
web session's hop chain ended, from the verifier on loopback, without
waiting for the node's `proven` report.

```
GET /v1/events?after=<seq>&wait=<1..25>[&epoch=<epoch>]
Authorization: Bearer <SCARLETT_VERIFIER_KEY>

200 {"epoch":"<32 hex>","events":[{"seq":41,"job_id":"…","attempt":"…","kind":"complete","committed_at_ms":1791400100000}],"next":41}
200 {"epoch":"<32 hex>","events":[],"next":42,"reset":true}
204                                          `wait` seconds passed with no event
400 {"error":"invalid after"}                `after` missing or not a decimal integer
400 {"error":"invalid wait"}                 `wait` outside 1-25 (default 20)
401, 503                                     as on every route
```

Fixtures: `events.json`, `events-reset.json`.

- **Events.** One per terminal commit of a web session (relay and browser
  policies alike), appended only after the commit: `complete` once the
  final hop's receipt and its body file are durable (the page can be read
  with `GET …/body` at once), `rejected` once a hop's rejection is
  committed. A followable redirect hop, a `verifier_busy` refusal (nothing
  spent), a revocation and expiry are not events. X and Reddit sessions
  have none in this release.
- **Positions.** `seq` counts from 1 in each epoch. A reply carries the
  events with `seq > after`, oldest first, at most 1000; `next` is the last
  one's `seq` (or `after` itself when there are none), to pass as `after`
  next. The reply comes as soon as there is at least one event, else after
  `wait` seconds as 204.
- **Epoch and reset.** `epoch` is random per verifier process start. The
  ring keeps the last 10,000 events in memory only. When `after` is not a
  position this ring can continue from (beyond its newest event, which is
  what a position from before a restart looks like, or older than the
  oldest event it still holds) or the request's `epoch` is not the current
  one, the answer is immediate: no events, `"reset":true` and the newest
  `seq` as `next`. The consumer then re-syncs from its own records (the
  node reports and the reconciler, which never depended on the feed) and
  continues from `next`. Pass the last reply's `epoch` to have a restart
  detected even when the new process's positions overlap the old ones.
- **Ingestion stays idempotent** by attempt and fence on the app's side: an
  event and the node's `proven` report for the same attempt may both arrive.
- The verifier never holds its session lock while a request waits, and has
  no outbound calls: it still holds no app credentials.

## 12. Relay transport 2: kept connections, PING/PONG, waiting connections

Added with node 0.1.17 (design C1, server side). One-shot transport 1 is
gone: every relay session (web and X) declares transport 2.

### 12.1 Frames
| Kind | Byte | Direction | Payload |
|---|---|---|---|
| `HELLO` | 1 | supplier → verifier | `{"version":1,"transfers":<n>,"transport":2}` (`relay-hello.json`). `transport` is required and must be 2; any other hello ends the session. |
| `DONE` | 23 | verifier → supplier | `{"status":"complete","keep":true}` or `…"keep":false}` (`relay-done-keep.json`). |
| `PING` | 27 | supplier → verifier | empty; only while the connection waits for a token |
| `PONG` | 28 | verifier → supplier | empty; the answer to each `PING` |

Outside a session a connection carries only the token line
(`<64 lowercase hex>\n`, as before), `PING` and `PONG`. No frame kind is a
lowercase hex digit, so the first byte tells a token from a frame.

### 12.2 Session loop
- **keep.** After a verified web hop the verifier sends `OUTCOME` and then
  `DONE` with `"keep":true` when the connection may wait for the
  supplier's next token, which takes it back to the waiting state of 12.3.
  With `"keep":false` it closes. X and Reddit relay sessions always end with
  `"keep":false`.
- **Fail-closed.** After `FAILED` (including `verifier_busy`), or any
  framing or protocol error, the verifier closes the connection. A supplier
  reuses a connection only after an explicit `"keep":true` and never after
  a failure; a `DONE` it cannot parse means close.
- **Every session presents its own token,** and starts from fresh state:
  its own rustls client to the target, keys, sequence numbers and OT. The
  session's traffic keys are wiped from memory when it ends, before the
  connection reads another token (rustls wipes its copies; the verifier
  overwrites its record keys and the revealed client key in place).
- **Web only.** A kept connection takes web tokens only. Any other kind of
  token on it closes the connection without spending anything.
- **Stragglers.** The supplier may still be forwarding the last target's
  bytes when `DONE` goes out. While a kept connection waits, `FROM_SERVER`
  and `SERVER_EOF` frames are discarded unread (at most 256 KiB per wait);
  on a new connection they close it.

### 12.3 Waiting for a token
- A new connection must send its token or a `PING` within **10 s** of its
  TLS handshake. Its first `PING` gives it the long wait: **60 s** from when
  it began waiting. A kept connection waits **60 s** from `DONE`. The wait is
  absolute: `PING`s are answered but do not extend it further, and a wait
  answers at most 16 of them. When the wait runs out the connection closes.
- The supplier pings every 15 s while idle and retires connections idle
  for 45 s, well inside the 60 s.
- **Places.** Every connection that has not presented a token, new or kept,
  holds a waiting place: at most `SCARLETT_VERIFIER_PRE_TOKEN_LIMIT` (2,048)
  in all and `SCARLETT_VERIFIER_PRE_TOKEN_PER_ADDRESS` (64) per source
  address (an IPv4 address, or an IPv6 /64). A connection that finds no
  place is closed right after the TCP accept. A kept connection needs a
  place again at `DONE`; without one `DONE` says `"keep":false`.
- **Session slots.** A connection takes one of `SCARLETT_VERIFIER_CONCURRENCY`
  session slots only when its token arrives (it used to take one at TCP
  accept), and gives it back when the session ends. A web session that
  finds no session slot or web slot gets `FAILED {"reason":"verifier_busy"}`
  and nothing is spent; an X or Reddit session that finds no session slot is
  closed unspent.

| Variable | Default | Range |
|---|---|---|
| `SCARLETT_VERIFIER_PRE_TOKEN_LIMIT` | 2048 | 16 to 65,536 |
| `SCARLETT_VERIFIER_PRE_TOKEN_PER_ADDRESS` | 64 | 1 to the limit |

One node holds at most one waiting connection per web slot (its pre-dials
and the hops about to present a token; `SCARLETT_WEB_CONCURRENCY` is at most
32) plus its warm pool (at most 2, and 2 more while it replaces them), so a
single node at full concurrency never meets the default per-address cap. A
local harness that runs several nodes on one address (127.0.0.1), or
operators behind one NAT address, may need a larger one.

### 12.4 Capacity
`GET /v1/capacity` (`capacity.json`): `active_connections` now counts the
connections in a session (holding a session slot), and a new `pre_token`
object reports the waiting connections:
`{"connections":5,"limit":2048,"per_address_limit":8,"refused_global":0,"refused_per_address":1}`.
The refusal counters count connections closed at accept for want of a
place, and kept connections that could not keep one at `DONE`, since the
verifier started.

## 13. `relay-web` pre-dial (E1)

With node 0.1.17 the node may start a hop's helper before it accepts the
lease, so the verifier's TCP and TLS round trips overlap the accept.

- The first stdin line is the usual input with `"predial": true` and no
  `token`. `relay-web` then dials the verifier (TCP and TLS, nothing else)
  and waits for a second line, `{"token":"<64 lowercase hex>"}`, at most the
  hop's own `timeout_ms` from its start. Exactly one of `token` and
  `predial` must be given; the input may end in a newline.
- **No token before accept.** Until the token line arrives nothing is sent
  on the verifier connection but, after 5 s, a `PING` that asks for the
  verifier's long wait. Nothing reaches the target.
- **Target first, as always.** With the token, the hop connects to the
  target, then presents the token on the pre-dialed connection, or on a
  fresh one if the verifier closed it meanwhile or its wait is nearly over
  (that costs one dial, never a token). Ordering is unchanged: target TCP
  connect, then the token, then the session.
- **Abort.** End of input before the token line exits 0 and prints
  `{"status":"predial_aborted", …verifier counters…, "duration_ms", "diagnostics"}`:
  no token was sent and no target reached. A malformed token line, or no
  token by the deadline, fails as `fetch_failed`, unsent.
- **Diagnostics.** A helper span `predial_wait` covers the wait;
  `control_config`, `verifier_tcp_connect` and `verifier_tls` keep measuring
  the dial, which now overlaps it, so the dial's cost on the critical path
  is its end minus the end of `predial_wait`, when positive.

## 14. `scarlett-prover serve` (C1 node side)

One long-lived helper per node process runs the node's web hops over warm
verifier connections. Both ways: a big-endian u32 length, then that many
bytes of JSON (at most 1 MiB). It exits when stdin ends; stdout carries
only replies.

| Request (stdin) | Meaning |
|---|---|
| `{"type":"pool","size":2,"verifier":"host:port","verifier_ca_file":null,"plaintext_fixture":false}` | the verifier and how many warm connections to keep, 0 to 4 (the node sends `min(2, free web slots)`) |
| `{"type":"hop","id":"<1-64 of [A-Za-z0-9_-]>","job":"<optional>","input":{…}}` | a hop: `relay-web`'s input without `predial`, `token` optional; `job` lets a redirect hop take the connection its previous hop left |
| `{"type":"token","id":"…","token":"<64 lowercase hex>"}` | the accept returned the token: the hop runs |
| `{"type":"cancel","id":"…"}` | the accept failed: the hop ends unsent; ignored after a token |

| Reply (stdout) | Meaning |
|---|---|
| `{"type":"ready","version":1}` | once, at start |
| `{"type":"presenting","id":"…"}` | written and flushed right before the hop's token goes out. A node that never got it knows the token was not sent |
| `{"type":"summary","id":"…","summary":{…}}` | `relay-web`'s summary; its verifier counters cover only what this hop used of the connection |
| `{"type":"error","id":"…","class":"…","error":"…","presented":false,"diagnostics":{…}}` | `class` as `SCARLETT_WEB_ERROR`; `error` is the one-line cause (it keeps the relay misuse and unopened texts) |
| `{"type":"cancelled","id":"…","diagnostics":{…}}` | the hop ended before its token: nothing sent, no target reached |

Pool policy: warm connections are dialed in the background, pinged at once
(for the verifier's long wait) and every 15 s, retired after 45 s idle, and
replaced the moment one is taken. A hop takes the connection its job's
previous hop left (kept up to 10 s), else the most recently used warm one,
else dials (spans `pool_checkout_warm` / `pool_checkout_cold`). A
connection found closed or near the end of its wait before the token is
sent is dropped and the hop dials fresh. After the session, a connection
the verifier kept goes back to the pool (or is reserved for the job's next
redirect hop); one that failed is closed. A hop that fails before its
token (target unreachable, cancelled) gives its connection back.

Bounds. Every hop is answered, `summary`, `error` or `cancelled`, by its
`timeout_ms` deadline plus 1 s, whatever it meets (a hop task that fails
unexpectedly is answered as `fetch_failed`), and the node treats a daemon
that misses that as stuck and restarts it. Within the deadline:
- the target's TCP connection (or the proxy's tunnel) gets attempts of 5,
  10 and 10 s, each on a fresh socket; only an attempt with no answer is
  retried, and since it comes before the token a retry spends nothing;
- a verifier dial is bounded by 10 s, and a dial that failed fast is tried
  twice more;
- a hop waiting for its token closes its connection before the verifier's
  wait for it ends, and dials again once the token comes;
- the session itself is bounded by the verifier's hop clock.

The daemon's stderr is part of the node's log (each line prefixed
`web daemon:`). It always notes the pool losing or regaining the verifier,
a refused hop request, and a hop that stays in one step for over 15 s (120 s
in its session). With `SCARLETT_WEB_DAEMON_LOG=1` on the node (which sets
`SCARLETT_SERVE_LOG=1` for the daemon) both sides log every hop's steps.
Lines carry hop ids, steps, classes and times: never a token, job URL or
target address.

## 15. Verifier Receipt Attestation (`scarlett-verifier-receipt/1`)

Every completed `web_read` receipt (and completed `x_read` receipt) carries an
`"attestation"` object signed with the verifier's Ed25519 signing key
(`SCARLETT_VERIFIER_SIGNING_KEY` or `SCARLETT_VERIFIER_SIGNING_KEY_FILE`,
published via `GET /v1/keys`):

```json
{
  "type": "scarlett-verifier-receipt/1",
  "key_id": "verifier-<16 lowercase hex>",
  "receipt_sha256": "<64 lowercase hex>",
  "signed_at_ms": 1791400001540,
  "signature": "<base64url no padding>"
}
```

- **`key_id`**: `"verifier-" + hex(sha256(raw_32byte_ed25519_pubkey))[:16]`.
- **`receipt_sha256`** (for `status: "web_read"`): 64 lowercase hex SHA-256 of
  the compact sorted-key UTF-8 JSON (no HTML escaping):
  `{"attempt":<attempt>,"expires_at_ms":<expires_at_ms>,"fence":<fence>,"hops":[{"body_bytes":<body_bytes>,"body_sha256":<body_sha256>,"cert_chain_sha256":<cert_chain_sha256>,"index":<index>,"leaf_cert_sha256":<leaf_cert_sha256>,"response_sha256":<response_sha256>,"server_name":<server_name>,"status_code":<status_code>,"url":<url>},...],"job_id":<job_id>,"request_sha256":<request_sha256>,"status":"web_read"}`.
  Releasing the body file (`body_released_at_ms`) does not change
  `receipt_sha256` or `attestation`.
- **`signature`**: `base64url` without padding of
  `Ed25519.Sign(priv, "scarlett-verifier-receipt/1\x00" || canonicalEnvelope)`,
  where `canonicalEnvelope` is the compact sorted-key UTF-8 JSON
  `{"key_id":<key_id>,"receipt_sha256":<receipt_sha256>,"signed_at_ms":<signed_at_ms>,"type":"scarlett-verifier-receipt/1"}`.
- **Fixture vector** (`session-web-complete.json` and `session-web-released.json`):
  uses the deterministic 32-byte test Ed25519 seed of `0x77` repeated 32 times
  (`7777777777777777777777777777777777777777777777777777777777777777`) and
  `signed_at_ms = 1791400001540`.
