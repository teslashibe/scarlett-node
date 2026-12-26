# ghcr.io/teslashibe/scarlett-supplier (k8s-control#4738): a headless,
# non-root scarlett-node for the scarlett-supplier StatefulSet, with the
# linux-amd64 x-login and web browser runtimes the root Dockerfile does not
# ship (its browser tier reports runtime_missing). Build from the repository
# root:
#
#     docker build -f deploy/supplier/Dockerfile --platform linux/amd64 .
#
# Base image pins:
# - golang: the repository root Dockerfile.
# - rust and debian: the buildBaseImages that k8s-control's
#   baremetal/scarlett/verifier-release.json records for the production
#   scarlett-node image (built from the root Dockerfile, whose rust and
#   debian lines carry no digest).
# - node: the node:24.22.1-bookworm-slim pin of smore-agents' Dockerfile (no
#   node image is pinned in this repository). The two prepare scripts need
#   only Node >= 18, npm and tar; the runtimes carry their own pinned Node.
#
# The pod runs as uid 10001 from its first process: no gosu, no root
# entrypoint. The init container runs /usr/local/bin/seed-managed-state from
# this same image to seed SCARLETT_STATE_DIR from the shard Secret.

ARG NODE_IMAGE=node:24.22.1-bookworm-slim@sha256:be8204d4bd327363357f532187b752ff62759c31bedf98e9e18fc08c9cbd605c

FROM golang:1.26.12-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS go
WORKDIR /src
COPY go.mod go.sum ./
COPY third_party/x-go ./third_party/x-go
COPY third_party/reddit-go ./third_party/reddit-go
COPY third_party/impersonate-go ./third_party/impersonate-go
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/scarlett-node . && \
    dir="$(go list -m -f '{{.Dir}}' github.com/teslashibe/open-agent-api)" && \
    cp "$dir/codex_profile.json" "$dir/codex_scaffold.json" /out/

FROM rust:1.95-bookworm@sha256:6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1 AS prover
WORKDIR /src/prover
COPY prover/ ./
RUN cargo build --release --locked

# Both scripts download only pinned, sha256-checked artifacts (Node 22.23.3,
# python-build-standalone CPython 3.13.16, hash-locked wheels) and verify
# their output. Chrome for Testing is not downloaded here: the node fetches
# the pinned build itself into $SCARLETT_STATE_DIR/web-browser-bin
# (internal/webruntime/browser.go:133).
FROM ${NODE_IMAGE} AS resources
WORKDIR /src
COPY scripts/ ./scripts/
COPY third_party/social-login/ ./third_party/social-login/
COPY third_party/web-browser/ ./third_party/web-browser/
RUN node scripts/prepare-x-login-runtime.mjs linux-x64 /out/res/x-login-runtime && \
    node scripts/prepare-web-runtime.mjs linux-x64 /out/res /out/res/x-login-runtime

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
# APT_DAY (the helper's {day} build arg) refreshes the upgrade layer daily.
ARG APT_DAY=unset
# Chrome for Testing's shared libraries: Playwright's chromium list for
# debian12 (the Ubuntu 24.04 names in k8s-control
# baremetal/scarlett-node/install.sh without their t64 suffix), plus the fonts
# pages render with. python3 runs the seed and the egress probe; sh,
# id and stat (the pair helper's probes) come with the base image.
RUN echo "apt day ${APT_DAY}" && apt-get update && apt-get upgrade -y && \
    apt-get install -y --no-install-recommends ca-certificates python3 \
      libasound2 libatk-bridge2.0-0 libatk1.0-0 libatspi2.0-0 libcairo2 libcups2 \
      libdbus-1-3 libdrm2 libgbm1 libglib2.0-0 libnspr4 libnss3 libpango-1.0-0 libx11-6 libxcb1 \
      libxcomposite1 libxdamage1 libxext6 libxfixes3 libxkbcommon0 libxrandr2 \
      fonts-liberation fonts-noto-color-emoji libfontconfig1 libfreetype6 && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --gid 10001 node && \
    useradd --uid 10001 --gid 10001 --home-dir /var/lib/scarlett-node --no-create-home --shell /usr/sbin/nologin node && \
    install -d -m 0700 -o 10001 -g 10001 /var/lib/scarlett-node
COPY --from=go /out/scarlett-node /usr/local/lib/scarlett-node/scarlett-node
COPY --from=go /out/codex_profile.json /out/codex_scaffold.json /usr/local/lib/scarlett-node/
COPY --from=prover /src/prover/target/release/scarlett-prover /usr/local/lib/scarlett-node/scarlett-prover
COPY --from=resources /out/res/ /usr/local/lib/scarlett-node/
COPY deploy/supplier/seed-managed-state.py /usr/local/bin/seed-managed-state
# kubectl exec and the pair helper call `scarlett-node` by name; the node
# resolves this link to /usr/local/lib/scarlett-node for its resources.
RUN chmod 0755 /usr/local/bin/seed-managed-state && \
    ln -s /usr/local/lib/scarlett-node/scarlett-node /usr/local/bin/scarlett-node
# HOME is the PVC mount; the state dir is a subdirectory of it, created and
# owned by uid 10001 (local-path PV roots are root-owned, and the node's
# CheckOwnedDir requires its own uid). The runtimes are read from the image;
# everything the node writes (identity.json, attempts/, web-runtime/,
# web-browser/, web-browser-bin/) lands under SCARLETT_STATE_DIR.
ENV HOME=/var/lib/scarlett-node \
    SCARLETT_STATE_DIR=/var/lib/scarlett-node/state \
    SCARLETT_X_LOGIN_RESOURCE_DIR=/usr/local/lib/scarlett-node \
    SCARLETT_PROVER=/usr/local/lib/scarlett-node/scarlett-prover \
    SCARLETT_CODEX_PROFILE=/usr/local/lib/scarlett-node/codex_profile.json \
    SCARLETT_CODEX_SCAFFOLD=/usr/local/lib/scarlett-node/codex_scaffold.json
USER 10001:10001
WORKDIR /var/lib/scarlett-node
ENTRYPOINT ["/usr/local/lib/scarlett-node/scarlett-node"]
CMD ["run"]
