#!/usr/bin/python3 -I
"""Seed a scarlett-supplier pod's managed state from its shard Secret.

    seed-managed-state --shard scarlett-supplier-0 --shard-dir /run/shard \\
        --state /var/lib/scarlett-node/state

k8s-control#4738. It runs in the supplier pod's init container as uid 10001,
never as root, with the shard Secret (sealed on the Mac by k8s-control's
baremetal/eu-prod/seal-mac-scarlett-supplier.py) mounted read-only at
--shard-dir. The node refuses symlinks, so it cannot read the Secret mount
(<key> -> ..data/<key> -> ..<timestamp>/<key>) itself; this copies it into
SCARLETT_STATE_DIR on the pod's PVC. Python 3.11 standard library only.

The Secret holds one key per file plus manifest.json:
    {"version": 1, "run_id", "shard", "shards", "namespace", "state_dir",
     "dirs": [{"path", "mode": "0700"}],
     "files": [{"key", "path", "mode": "0600", "sha256", "policy"}]}

1. Refuse unless manifest.shard == --shard (default $SCARLETT_SHARD, else
   $POD_NAME) and manifest.state_dir == --state (and $SCARLETT_STATE_DIR, when
   set). Each pod's workload names its shard: a pod mounts only its own
   shard Secret, so pods and shards are bound one to one.
2. Read every listed key (only inside --shard-dir) and verify its sha256.
3. Paths come only from the manifest, never from key names, and must be
   relative with no `.` or `..`: accounts/<service>-<id>/session.json,
   accounts/<service>-<id>/generation-<48 hex>/session.json, or one of the
   fixed top-level names the sealer emits, each with the sealer's policy.
   accounts.json must name exactly the bundle's session files.
4. The state dir is created (0700) if missing; it must be a real directory
   owned by this uid. Its parent (the PVC mount) must exist.
5. <state>/.seed-bundle holds the sha256 of the manifest bytes. If it matches,
   exit 0 without writing anything: a pod restart keeps the runtime's state.
6. Otherwise, under umask 077: create `dirs` in order (0700), then write each
   file by temp file + fsync + rename (0600). `replace` files are written on
   every new bundle; `seed-once` files only when absent (the node owns them
   from then on). Then remove the accounts/ directories the new accounts.json
   no longer names, and write the marker last.
7. Nothing else is touched: attempts/, web-*, status.json, identity.json and
   every other path outside the manifest stay as they are.

Output is one JSON line of counts, the manifest's first 12 hex and its run id
(not secret: compare it across both pods' logs, it must match). No value,
username, key or path is ever printed. Exit 0 when seeded or unchanged, 1 on
any refusal.
"""
import argparse
import errno
import hashlib
import json
import os
import re
import shutil
import stat
import sys

MARKER = ".seed-bundle"
MANIFEST_KEY = "manifest.json"
MAX_BYTES = 1024 * 1024  # Kubernetes caps a whole Secret at 1 MiB
REPLACE = "replace"
SEED_ONCE = "seed-once"
# The fixed top-level files seal-mac-scarlett-supplier.py emits, with its policy.
TOP_LEVEL = {
    "accounts-mode": REPLACE,
    "accounts.json": REPLACE,
    "web-egress-proxy": REPLACE,
    "web-egress-proxy.second": REPLACE,
    "x-egress-proxy": REPLACE,
    "x-egress-proxy.second": REPLACE,
    "reddit-egress-proxy": REPLACE,
    "reddit-egress-proxy.second": REPLACE,
    "reddit-identities.json": SEED_ONCE,
    "x-identities.json": SEED_ONCE,
    "x-warmup.json": SEED_ONCE,
    "x-cooldowns.json": SEED_ONCE,
    "x-reads.json": SEED_ONCE,
    "account-health.json": SEED_ONCE,
}
ACCOUNT_DIR = re.compile(r"(reddit_read|x_read)-[a-z0-9_-]{1,32}")
GENERATION = re.compile(r"generation-[0-9a-f]{48}")
SECRET_KEY = re.compile(r"[-._a-zA-Z0-9]{1,253}")
HEX64 = re.compile(r"[0-9a-f]{64}")
RUN_ID = re.compile(r"[A-Za-z0-9._:-]{1,64}")
MANIFEST_FIELDS = {"version", "run_id", "shard", "shards", "namespace", "state_dir", "dirs", "files"}


class Refuse(Exception):
    """A refusal: a short reason and non-secret details (indexes and counts only)."""

    def __init__(self, reason, **details):
        Exception.__init__(self, reason)
        self.reason, self.details = reason, details


def emit(stream, record):
    stream.write(json.dumps(record, sort_keys=True) + "\n")
    stream.flush()


def strict_json(raw, what):
    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                raise Refuse("invalid_json", file=what)
            out[k] = v
        return out

    def constant(_):
        raise Refuse("invalid_json", file=what)

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
    except (UnicodeDecodeError, ValueError):
        raise Refuse("invalid_json", file=what)


def classify(path):
    """'session' or the top-level name's policy; refuses any other shape."""
    if not isinstance(path, str) or not path or path.startswith("/") or "\\" in path or "\0" in path:
        raise Refuse("unsafe_path")
    parts = path.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise Refuse("unsafe_path")
    if len(parts) == 1 and parts[0] in TOP_LEVEL:
        return TOP_LEVEL[parts[0]]
    if (parts[0] == "accounts" and len(parts) in (3, 4) and ACCOUNT_DIR.fullmatch(parts[1])
            and parts[-1] == "session.json" and (len(parts) == 3 or GENERATION.fullmatch(parts[2]))):
        return "session"
    raise Refuse("path_not_allowed")


def valid_dir(path):
    if not isinstance(path, str) or not path or path.startswith("/") or "\\" in path or "\0" in path:
        return False
    parts = path.split("/")
    if any(p in ("", ".", "..") for p in parts) or parts[0] != "accounts" or len(parts) > 3:
        return False
    return (len(parts) < 2 or ACCOUNT_DIR.fullmatch(parts[1]) is not None) and \
        (len(parts) < 3 or GENERATION.fullmatch(parts[2]) is not None)


def read_shard(shard_dir, key, budget):
    """A key's bytes, read through the Secret mount's symlinks but never outside it."""
    if not isinstance(key, str) or not SECRET_KEY.fullmatch(key) or key.startswith(".."):
        raise Refuse("unsafe_key")
    root = os.path.realpath(shard_dir)
    real = os.path.realpath(os.path.join(shard_dir, key))
    if not real.startswith(root + os.sep):
        raise Refuse("key_outside_shard")
    try:
        with open(real, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise Refuse("key_not_a_file")
            data = f.read(min(MAX_BYTES, budget) + 1)
    except FileNotFoundError:
        raise Refuse("key_missing")
    if len(data) > min(MAX_BYTES, budget):
        raise Refuse("shard_too_large")
    return data


def check_manifest(m, pod, state):
    if not isinstance(m, dict) or set(m) != MANIFEST_FIELDS or type(m["version"]) is not int or m["version"] != 1:
        raise Refuse("invalid_manifest")
    if not isinstance(m["run_id"], str) or not RUN_ID.fullmatch(m["run_id"]):
        raise Refuse("invalid_manifest", field="run_id")
    if not isinstance(m["shard"], str) or not isinstance(m["namespace"], str) or not isinstance(m["shards"], list) \
            or m["shard"] not in m["shards"] or not isinstance(m["state_dir"], str):
        raise Refuse("invalid_manifest")
    if m["shard"] != pod:
        raise Refuse("shard_mismatch")
    if m["state_dir"] != state:
        raise Refuse("state_dir_mismatch")
    if not isinstance(m["dirs"], list) or not isinstance(m["files"], list) or not m["files"]:
        raise Refuse("invalid_manifest")
    dirs = []
    for i, d in enumerate(m["dirs"]):
        if not isinstance(d, dict) or set(d) != {"path", "mode"} or d["mode"] != "0700" or not valid_dir(d["path"]):
            raise Refuse("invalid_dir", index=i)
        parent = os.path.dirname(d["path"])
        if d["path"] in dirs or (parent and parent not in dirs):
            raise Refuse("invalid_dir", index=i)
        dirs.append(d["path"])
    keys, paths = set(), set()
    for i, f in enumerate(m["files"]):
        if not isinstance(f, dict) or set(f) != {"key", "path", "mode", "sha256", "policy"} or f["mode"] != "0600" \
                or not isinstance(f["sha256"], str) or not HEX64.fullmatch(f["sha256"]):
            raise Refuse("invalid_file", index=i)
        try:
            kind = classify(f["path"])
        except Refuse as r:
            raise Refuse(r.reason, index=i)
        if f["policy"] != (REPLACE if kind == "session" else kind):
            raise Refuse("policy_mismatch", index=i)
        if f["key"] == MANIFEST_KEY or f["key"] in keys or f["path"] in paths:
            raise Refuse("duplicate_file", index=i)
        parent = os.path.dirname(f["path"])
        if parent and parent not in dirs:
            raise Refuse("missing_dir", index=i)
        keys.add(f["key"])
        paths.add(f["path"])
    for need in ("accounts-mode", "accounts.json"):
        if need not in paths:
            raise Refuse("missing_file", file=need)
    return dirs


def referenced_accounts(raw, state, files):
    """The accounts/ directory names the bundle's accounts.json names.

    Every path must be one of the bundle's session files, under state, in the
    <service>-<id> directory its entry names, and every session file must be named.
    """
    doc = strict_json(raw, "accounts.json")
    if not isinstance(doc, dict) or doc.get("version") != 1 or not isinstance(doc.get("accounts"), list):
        raise Refuse("invalid_accounts_json")
    sessions = {f["path"] for f in files if f["path"].startswith("accounts/")}
    named, dirs = set(), set()
    for i, entry in enumerate(doc["accounts"]):
        if not isinstance(entry, dict) or not all(isinstance(entry.get(k), str) for k in ("id", "service", "path")):
            raise Refuse("invalid_accounts_json", index=i)
        path = entry["path"]
        if not path.startswith(state + "/") or os.path.normpath(path) != path:
            raise Refuse("accounts_path_outside_state", index=i)
        rel = path[len(state) + 1:]
        if rel not in sessions or rel.split("/")[1] != "%s-%s" % (entry["service"], entry["id"]):
            raise Refuse("accounts_path_not_in_bundle", index=i)
        named.add(rel)
        dirs.add(rel.split("/")[1])
    if named != sessions:
        raise Refuse("unreferenced_session", count=len(sessions - named))
    return dirs


def owned_dir(path, reason):
    """lstat path: a real directory owned by this uid, or refuse."""
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise Refuse(reason + "_not_a_directory")
    if info.st_uid != os.geteuid():
        raise Refuse(reason + "_not_owned")
    return info


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_file(directory, name, data, exclusive):
    """Temp file + fsync, then rename (or link, which never replaces) onto name.

    Returns False when exclusive and name already exists. The temp name is
    fixed, so a crash leaves at most one, replaced on the next run.
    """
    target = os.path.join(directory, name)
    tmp = os.path.join(directory, "." + name + ".seed-tmp")
    try:
        if stat.S_ISDIR(os.lstat(tmp).st_mode):
            raise Refuse("temp_not_a_file")
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), 0o600)
            os.fsync(f.fileno())
        if exclusive:
            try:
                os.link(tmp, target)
            except FileExistsError:
                return False
        else:
            os.rename(tmp, target)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
    fsync_dir(directory)
    return True


def seed(shard_dir, state, pod):
    counts = {"files": 0, "written": 0, "kept": 0, "dirs_created": 0, "accounts_removed": 0}
    if not pod:
        raise Refuse("shard_missing")
    if not os.path.isabs(state) or os.path.normpath(state) != state:
        raise Refuse("state_not_absolute")
    env_state = os.environ.get("SCARLETT_STATE_DIR")
    if env_state and env_state != state:
        raise Refuse("state_env_mismatch")

    manifest_raw = read_shard(shard_dir, MANIFEST_KEY, MAX_BYTES)
    digest = hashlib.sha256(manifest_raw).hexdigest()
    manifest = strict_json(manifest_raw, MANIFEST_KEY)
    dirs = check_manifest(manifest, pod, state)
    summary = {"manifest_sha256": digest[:12], "run_id": manifest["run_id"]}

    budget, data = MAX_BYTES, {}
    for i, f in enumerate(manifest["files"]):
        try:
            raw = read_shard(shard_dir, f["key"], budget)
        except Refuse as r:
            raise Refuse(r.reason, index=i)
        budget -= len(raw)
        if hashlib.sha256(raw).hexdigest() != f["sha256"]:
            raise Refuse("sha256_mismatch", index=i)
        data[f["path"]] = raw
    counts["files"] = len(data)
    keep_accounts = referenced_accounts(data["accounts.json"], state, manifest["files"])

    parent = os.path.dirname(state)
    try:
        if not stat.S_ISDIR(os.stat(parent).st_mode):
            raise Refuse("state_parent_missing")
    except FileNotFoundError:
        raise Refuse("state_parent_missing")
    os.umask(0o077)
    try:
        os.mkdir(state, 0o700)
        counts["dirs_created"] += 1
    except FileExistsError:
        pass
    info = owned_dir(state, "state")

    marker = os.path.join(state, MARKER)
    try:
        minfo = os.lstat(marker)
        if not stat.S_ISREG(minfo.st_mode):
            raise Refuse("marker_not_a_file")
        with open(marker, "rb") as f:
            if f.read(200).strip() == digest.encode():
                return dict(summary, seed="unchanged", **counts)
    except FileNotFoundError:
        pass

    if stat.S_IMODE(info.st_mode) != 0o700:
        os.chmod(state, 0o700)
    for rel in dirs:
        path = os.path.join(state, *rel.split("/"))
        try:
            os.mkdir(path, 0o700)
            counts["dirs_created"] += 1
        except FileExistsError:
            pass
        dinfo = owned_dir(path, "dir")
        if stat.S_IMODE(dinfo.st_mode) != 0o700:
            os.chmod(path, 0o700)

    # Every target is checked before the first file is written.
    plan = []
    for i, f in enumerate(manifest["files"]):
        rel = f["path"]
        directory = os.path.join(state, *rel.split("/")[:-1])
        name = rel.split("/")[-1]
        try:
            existing = os.lstat(os.path.join(directory, name))
        except FileNotFoundError:
            existing = None
        if existing is not None and not stat.S_ISREG(existing.st_mode):
            raise Refuse("target_not_a_file", index=i)
        plan.append((f, rel, directory, name, existing))
    for f, rel, directory, name, existing in plan:
        if f["policy"] == SEED_ONCE and existing is not None:
            counts["kept"] += 1
            continue
        if write_file(directory, name, data[rel], exclusive=f["policy"] == SEED_ONCE):
            counts["written"] += 1
        else:
            counts["kept"] += 1

    accounts = os.path.join(state, "accounts")
    if os.path.lexists(accounts):
        owned_dir(accounts, "accounts")
        for name in sorted(os.listdir(accounts)):
            path = os.path.join(accounts, name)
            entry = os.lstat(path)
            if name in keep_accounts or stat.S_ISLNK(entry.st_mode) or not stat.S_ISDIR(entry.st_mode):
                continue
            shutil.rmtree(path)
            counts["accounts_removed"] += 1
        fsync_dir(accounts)

    write_file(state, MARKER, digest.encode() + b"\n", exclusive=False)
    return dict(summary, seed="seeded", **counts)


def parse_args(argv):
    p = argparse.ArgumentParser(prog="seed-managed-state", description=__doc__.split("\n\n")[0])
    p.add_argument("--shard", default=os.environ.get("SCARLETT_SHARD") or os.environ.get("POD_NAME", ""),
                   help="the shard this pod seeds (default: $SCARLETT_SHARD, else $POD_NAME)")
    p.add_argument("--shard-dir", default="/run/shard", help="the shard Secret's read-only mount")
    p.add_argument("--state", default=os.environ.get("SCARLETT_STATE_DIR", ""),
                   help="SCARLETT_STATE_DIR (default: $SCARLETT_STATE_DIR)")
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        summary = seed(args.shard_dir, args.state, args.shard)
    except Refuse as r:
        emit(sys.stderr, dict(r.details, seed="refused", reason=r.reason))
        return 1
    except OSError as e:
        # Never str(e): it carries the path.
        emit(sys.stderr, {"seed": "refused", "reason": "os_error", "errno": errno.errorcode.get(e.errno, "unknown")})
        return 1
    except Exception as e:  # never a traceback: its message could carry a value
        emit(sys.stderr, {"seed": "refused", "reason": "internal_error", "type": type(e).__name__})
        return 1
    emit(sys.stdout, summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
