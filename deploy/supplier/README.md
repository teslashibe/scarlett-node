# scarlett-supplier image

`ghcr.io/teslashibe/scarlett-supplier` (k8s-control#4738): headless
scarlett-node for the `scarlett-supplier` StatefulSet in eu-prod, with the
linux-amd64 x-login and web browser runtimes.

```
docker build -f deploy/supplier/Dockerfile --platform linux/amd64 .
```

## Base images

| Stage | Image | Pin source |
|---|---|---|
| go | `golang:1.26.12-alpine@sha256:4d2cf55d…bbe` | root `Dockerfile` |
| prover | `rust:1.95-bookworm@sha256:6258907a…4a1` | k8s-control `baremetal/scarlett/verifier-release.json` `buildBaseImages` (the production scarlett-node image) |
| resources | `node:24.22.1-bookworm-slim@sha256:be8204d4…605c` (`NODE_IMAGE` build arg) | smore-agents `Dockerfile` (this repository pins no node image) |
| runtime | `debian:bookworm-slim@sha256:8fc23199…e2c` | k8s-control `baremetal/scarlett/verifier-release.json` `buildBaseImages` |

## Runtime layout

- `/usr/local/lib/scarlett-node/`: `scarlett-node`, `scarlett-prover`,
  `x-login-runtime/`, `web-runtime-linux-amd64.tar.gz`, `web-runtime.json`,
  `codex_profile.json`, `codex_scaffold.json`. `/usr/local/bin/scarlett-node`
  links to the binary.
- `/usr/local/bin/seed-managed-state`: the init container's seed.
- User `node`, uid and gid 10001. The image never runs as root and has no gosu.
- `HOME=/var/lib/scarlett-node` (the PVC) and
  `SCARLETT_STATE_DIR=/var/lib/scarlett-node/state`. Chrome for Testing is
  downloaded by the node at runtime into `$SCARLETT_STATE_DIR/web-browser-bin`,
  and the web runtime is unpacked into `$SCARLETT_STATE_DIR/web-runtime`.

## Browser capacity and memory

The browser tier renders up to 16 pages at once
(`SCARLETT_WEB_BROWSER_CONCURRENCY`, 1 to 16), never more than web capacity
(`SCARLETT_WEB_CONCURRENCY`): a browser page is a web page too. With
`SCARLETT_WEB_CONCURRENCY=auto` the web limit starts at 4 and can fall to 2,
which clips the browser, so a supplier that wants more than 4 browser pages
sets web explicitly (16 for 8 browser pages, 24 or 32 for 16). 17 browser
pages, or more browser pages than web, fail the node's configuration check.
The coordinator's browser capacity limit is the same: 1 to 16 pages within
web capacity.

On Linux the node plans browser memory for the smaller of host RAM and its
cgroup's memory limit: cgroup v2 `memory.max` at its own cgroup (from
`/proc/self/cgroup`) and each ancestor up to `/sys/fs/cgroup`, else cgroup v1
`memory.limit_in_bytes`. `max`, the v1 unlimited sentinel and limits at or
above host RAM count as unlimited. The browser is recycled above
1.25 GiB + 0.75 GiB × pages and killed above the larger of that plus 1.5 GiB
and a quarter of memory. The kill size also leaves a quarter of memory (at
least 2 GiB) for the node process, `/dev/shm` and the page cache, and recycling
stays 1.5 GiB below it. With the pod's 24 GiB limit on a 128 GiB host the
heartbeat's `kill_bytes` is:

| Browser pages | Recycle | Kill (`kill_bytes`) |
|---|---|---|
| 4 | 4.25 GiB | 6 GiB |
| 8 | 7.25 GiB | 8.75 GiB |
| 16 | 13.25 GiB | 14.75 GiB |

Without the cgroup bound the host's 128 GiB put the kill size at 32 GiB,
above the pod's limit, so the kernel's OOM killer could stop the pod before
the node recycled its browser. A pod limit under 8 GiB reports `memory_low`.

## Seeding

The init container runs with its own shard Secret mounted read-only. Each
pod mounts only its own shard, from one 1-replica StatefulSet per shard, and
the workload names the shard:

```
seed-managed-state --shard scarlett-supplier-0 --shard-dir /run/shard --state /var/lib/scarlett-node/state
```

`--shard` defaults to `$SCARLETT_SHARD`, else `$POD_NAME`.

It prints one JSON line with counts, `manifest_sha256` (12 hex) and `run_id`.
Both pods must log the same `run_id`. Exit 1 is a refusal with a reason code.
The module docstring gives the full contract.

Tests: `python3 -B -m unittest discover -s deploy/supplier -p 'test_*.py' -v`.
Set `K8S_CONTROL_REPO` to a k8s-control checkout to also seed a shard built
by the real sealer.
