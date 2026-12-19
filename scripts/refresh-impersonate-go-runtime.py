#!/usr/bin/env python3
"""Refresh the complete impersonate-go source snapshot from a reviewed commit.

The snapshot includes upstream source and tests so offline node builds never
need access to the private impersonate-go repository. UPSTREAM.json records
every shipped file's hash; local changes must be made in a new reviewed
upstream commit and copied with this script.
"""

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

MODULE = "github.com/teslashibe/impersonate-go"
REPOSITORY = "https://github.com/teslashibe/impersonate-go"


def git(source, *args):
    return subprocess.check_output(["git", "-C", str(source), *args])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="impersonate-go checkout")
    parser.add_argument("revision", help="reviewed commit, tag or ref")
    parser.add_argument("--version", required=True, help="module version from go.mod")
    args = parser.parse_args()
    revision = git(args.source, "rev-parse", "--verify", args.revision + "^{commit}").decode().strip()
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise SystemExit("Invalid upstream revision")
    names = sorted(git(args.source, "ls-tree", "-r", "--name-only", revision).decode().splitlines())
    if not names or not any(name.endswith(".go") for name in names):
        raise SystemExit("Upstream source is missing")
    root = Path(__file__).resolve().parents[1]
    destination = root / "third_party" / "impersonate-go"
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
        "module": MODULE,
        "version": args.version,
        "source_repository": REPOSITORY,
        "source_revision": revision,
        "scope": "Complete upstream source and tests at source_revision. No local changes. Every shipped file is hashed so offline builds use exactly the reviewed source.",
        "refresh": "python3 scripts/refresh-impersonate-go-runtime.py /path/to/impersonate-go <revision> --version <module-version>",
        "sha256": hashes,
    }
    (destination / "UPSTREAM.json").write_text(json.dumps(metadata, indent=2) + "\n")
    print(f"Refreshed {len(names)} source and fixture files at {revision} ({args.version})")


if __name__ == "__main__":
    main()
