#!/usr/bin/env python3
"""Refresh the reddit-go runtime snapshot from a reviewed commit.

The snapshot includes upstream source, commands, tests and fixtures so offline
node builds never need access to the private reddit-go repository. UPSTREAM.json
records every shipped file's hash; local changes must be made in a new reviewed
upstream commit and copied with this script.
"""

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

MODULE = "github.com/teslashibe/reddit-go"
REPOSITORY = "https://github.com/teslashibe/reddit-go"
# Upstream's post-insights test runs on a page captured while signed in, which
# identifies the account. Upstream keeps it; public snapshots leave it out.
LOGGED_IN_CAPTURES = ("testdata/poststats_", "poststats_unit_test.go")


def git(source, *args):
    return subprocess.check_output(["git", "-C", str(source), *args])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="upstream Go checkout")
    parser.add_argument("revision", help="reviewed commit, tag or ref")
    parser.add_argument("--version", required=True, help="module version from go.mod")
    parser.add_argument("--module", default=MODULE, help="upstream module path")
    parser.add_argument("--repository", default=REPOSITORY, help="upstream repository URL")
    parser.add_argument("--destination", help="third_party directory name; defaults to the module name")
    args = parser.parse_args()
    revision = git(args.source, "rev-parse", "--verify", args.revision + "^{commit}").decode().strip()
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise SystemExit("Invalid upstream revision")
    names = sorted(git(args.source, "ls-tree", "-r", "--name-only", revision).decode().splitlines())
    # Keep upstream engineering notes and CI configuration out of public releases.
    names = [name for name in names if not name.startswith(("docs/", ".claude/", ".cursor/", ".github/"))]
    names = [name for name in names if not name.startswith(LOGGED_IN_CAPTURES)]
    if not names or not any(name.endswith(".go") for name in names):
        raise SystemExit("Upstream source is missing")
    root = Path(__file__).resolve().parents[1]
    destination_name = args.destination or args.module.rsplit("/", 1)[-1]
    if not re.fullmatch(r"[a-z0-9-]+", destination_name):
        raise SystemExit("Invalid snapshot destination")
    destination = root / "third_party" / destination_name
    destination.mkdir(parents=True, exist_ok=True)
    for stale in sorted(destination.rglob("*"), reverse=True):
        if stale.is_file() or stale.is_symlink():
            stale.unlink()
        elif stale.is_dir():
            stale.rmdir()
    hashes = {}
    for name in names:
        content = git(args.source, "show", f"{revision}:{name}")
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        hashes[name] = hashlib.sha256(content).hexdigest()
    metadata = {
        "module": args.module,
        "version": args.version,
        "source_repository": args.repository,
        "source_revision": revision,
        "scope": "Upstream source, commands, tests and fixtures without internal documentation, CI configuration or the signed-in post-insights page capture and its test (testdata/poststats_*, poststats_unit_test.go). No local changes. Every shipped file is hashed so offline builds use exactly the reviewed source.",
        "refresh": f"python3 scripts/refresh-reddit-go-runtime.py /path/to/upstream <revision> --version <module-version> --module {args.module} --repository {args.repository} --destination {destination_name}",
        "sha256": hashes,
    }
    (destination / "UPSTREAM.json").write_text(json.dumps(metadata, indent=2) + "\n")
    print(f"Refreshed {len(names)} source and fixture files at {revision} ({args.version})")


if __name__ == "__main__":
    main()
