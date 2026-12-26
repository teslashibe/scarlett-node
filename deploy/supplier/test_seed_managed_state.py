"""Tests for seed-managed-state.py (k8s-control#4738).

Every handle, token and proxy here is synthetic. Shards are laid out as the
kubelet mounts a Secret: <key> -> ..data/<key>, ..data -> ..<timestamp>/.
The seed runs as a subprocess (python3 -I), as in the init container.

SealerInteropTest builds a shard with k8s-control's real sealer
(baremetal/eu-prod/seal-mac-scarlett-supplier.py, Builder) when
K8S_CONTROL_REPO names a checkout that has it, and is skipped otherwise.

    python3 -B -m unittest discover -s deploy/supplier -p 'test_*.py' -v
"""
import base64
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "seed-managed-state.py")
SHARD = "scarlett-supplier-0"
RUN_ID = "20261226T101500Z-0a1b2c3d"
GEN = "generation-" + "ab" * 24
SECRETS = ("synthetic-reddit-token-01", "synthetic-reddit-token-02", "synthetic-x-auth-token-01",
           "synthetic-x-ct0-01", "synthetic-user-01", "synthetic-user-02", "synthx01",
           "synthetic-proxy-pass", "synthetic-proxy-user", "1700000000000000001")


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


seed = load_module("seed_managed_state", SCRIPT)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compact(obj):
    return json.dumps(obj, separators=(",", ":")).encode()


def reddit_session(i, token=None):
    return compact({"username": "synthetic-user-%02d" % i, "token": token or "synthetic-reddit-token-%02d" % i,
                    "cookies": {"reddit_session": "synthetic-cookie-%02d" % i}})


def x_session(i):
    return compact({"auth_token": "synthetic-x-auth-token-%02d" % i, "ct0": "synthetic-x-ct0-%02d" % i,
                    "twid": "u%%3D17000000000000000%02d" % i, "user_agent": "Mozilla/5.0 (synthetic)"})


def bundle_files(state, reddit=(1, 2), proxy=b"http://synthetic-proxy-user:synthetic-proxy-pass@p.example:1080\n",
                 warmup=None, extra=()):
    """(key, path, data, policy) as the sealer emits them."""
    files = [("accounts-mode", "accounts-mode", b"managed\n", "replace")]
    registry, sessions = [], []
    for i in reddit:
        rel = "accounts/reddit_read-r%02d/session.json" % i
        registry.append({"id": "r%02d" % i, "service": "reddit_read", "path": state + "/" + rel, "concurrency": 1})
        sessions.append(("session.reddit_read-r%02d.json" % i, rel, reddit_session(i), "replace"))
    rel = "accounts/x_read-x01/%s/session.json" % GEN
    registry.append({"id": "x01", "service": "x_read", "path": state + "/" + rel, "concurrency": 2})
    sessions.append(("session.x_read-x01.json", rel, x_session(1), "replace"))
    files += sessions
    files.append(("accounts.json", "accounts.json", compact({"version": 1, "accounts": registry}), "replace"))
    files.append(("x-identities.json", "x-identities.json", compact({"version": 1, "identities": {
        state + "/" + rel: {"id": "1700000000000000001", "username": "synthx01", "stamp": sha(x_session(1))}}}),
        "seed-once"))
    files.append(("reddit-identities.json", "reddit-identities.json", compact({"version": 1, "identities": {}}),
                  "seed-once"))
    files.append(("x-warmup.json", "x-warmup.json", warmup or compact(
        {"version": 1, "accounts": {"1700000000000000001": {"aged": True, "day_reads": 3}}}), "seed-once"))
    for name in ("web-egress-proxy", "x-egress-proxy", "reddit-egress-proxy"):
        files.append((name, name, proxy, "replace"))
    files += list(extra)
    return files


def make_manifest(files, state, shard=SHARD, run_id=RUN_ID):
    dirs = set()
    for _, path, _, _ in files:
        parent = os.path.dirname(path)
        while parent and parent != os.path.dirname(parent):  # stops at "" and at "/"
            dirs.add(parent)
            parent = os.path.dirname(parent)
    manifest = {"version": 1, "shard": shard, "shards": ["scarlett-supplier-0", "scarlett-supplier-1"],
                "run_id": run_id, "namespace": "scarlett-supplier", "state_dir": state,
                "dirs": [{"path": d, "mode": "0700"} for d in sorted(dirs, key=lambda d: (d.count("/"), d))],
                "files": [{"key": k, "path": p, "mode": "0600", "sha256": sha(d), "policy": pol}
                          for k, p, d, pol in files]}
    return json.dumps(manifest, indent=1, sort_keys=True).encode() + b"\n"


def mount_secret(shard_dir, data, stamp="..2026_12_26_10_15_00.000000001"):
    """The kubelet's atomic-writer layout, files 0400, replacing any previous payload."""
    os.makedirs(shard_dir, exist_ok=True)
    for name in os.listdir(shard_dir):
        path = os.path.join(shard_dir, name)
        if os.path.islink(path):
            os.unlink(path)
        else:
            shutil.rmtree(path)
    payload = os.path.join(shard_dir, stamp)
    os.mkdir(payload)
    for key, value in data.items():
        with open(os.path.join(payload, key), "wb") as f:
            f.write(value)
        os.chmod(os.path.join(payload, key), 0o400)
    os.symlink(stamp, os.path.join(shard_dir, "..data"))
    for key in data:
        os.symlink(os.path.join("..data", key), os.path.join(shard_dir, key))


def snapshot(root):
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            path = os.path.join(dirpath, name)
            info = os.lstat(path)
            body = None
            if stat.S_ISREG(info.st_mode):
                with open(path, "rb") as f:
                    body = f.read()
            out[os.path.relpath(path, root)] = (stat.S_IMODE(info.st_mode), info.st_ino, info.st_mtime_ns, body)
    return out


class SeedCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="seed-test-")
        self.home = os.path.join(self.tmp, "pvc")  # the PVC mount, HOME
        os.mkdir(self.home, 0o755)
        self.state = os.path.join(self.home, "state")
        self.shard = os.path.join(self.tmp, "run", "shard")
        self.runs = []

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def mount(self, files, state=None, shard=SHARD, manifest=None, stamp="..2026_12_26_10_15_00.000000001"):
        data = {k: d for k, _, d, _ in files}
        data["manifest.json"] = manifest if manifest is not None else make_manifest(files, state or self.state, shard)
        mount_secret(self.shard, data, stamp)
        return data["manifest.json"]

    def run_seed(self, pod=SHARD, state=None, env=None, args=()):
        environ = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "POD_NAME": pod}
        environ.update(env or {})
        proc = subprocess.run([sys.executable, "-I", "-B", SCRIPT, "--shard-dir", self.shard,
                               "--state", state or self.state, *args], env=environ, capture_output=True, timeout=60)
        self.runs.append(proc)
        return proc

    def seeded(self, proc, stage="seeded"):
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["seed"], stage)
        return out

    def refused(self, proc, reason):
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertEqual(proc.stdout, b"")
        err = json.loads(proc.stderr)
        self.assertEqual((err["seed"], err["reason"]), ("refused", reason), err)
        return err

    def read(self, rel):
        with open(os.path.join(self.state, rel), "rb") as f:
            return f.read()


class SeedTest(SeedCase):
    def test_bytes_sha_and_modes(self):
        files = bundle_files(self.state)
        manifest = self.mount(files)
        self.assertTrue(os.path.islink(os.path.join(self.shard, "accounts.json")))
        self.assertTrue(os.path.islink(os.path.join(self.shard, "..data")))
        out = self.seeded(self.run_seed())
        self.assertEqual(out["manifest_sha256"], sha(manifest)[:12])
        self.assertEqual(out["run_id"], RUN_ID)
        self.assertEqual((out["files"], out["written"], out["kept"]), (len(files), len(files), 0))
        for key, rel, data, _ in files:
            self.assertEqual(self.read(rel), data, rel)
            self.assertEqual(sha(self.read(rel)), sha(data))
            info = os.lstat(os.path.join(self.state, rel))
            self.assertTrue(stat.S_ISREG(info.st_mode))
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o600, rel)
            self.assertEqual(info.st_uid, os.geteuid())
        for rel in ("", "accounts", "accounts/reddit_read-r01", "accounts/x_read-x01", "accounts/x_read-x01/" + GEN):
            info = os.lstat(os.path.join(self.state, rel))
            self.assertTrue(stat.S_ISDIR(info.st_mode))
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o700, rel)
        self.assertEqual(self.read(".seed-bundle"), sha(manifest).encode() + b"\n")
        self.assertEqual(stat.S_IMODE(os.lstat(os.path.join(self.state, ".seed-bundle")).st_mode), 0o600)
        left = [n for _, _, names in os.walk(self.state) for n in names if n.endswith(".seed-tmp")]
        self.assertEqual(left, [])

    def test_generation_subpath_created(self):
        self.mount(bundle_files(self.state))
        self.seeded(self.run_seed())
        path = os.path.join(self.state, "accounts", "x_read-x01", GEN, "session.json")
        self.assertEqual(self.read(os.path.relpath(path, self.state)), x_session(1))
        self.assertEqual(sorted(os.listdir(os.path.join(self.state, "accounts", "x_read-x01"))), [GEN])

    def test_second_run_is_a_no_op(self):
        self.mount(bundle_files(self.state))
        self.seeded(self.run_seed())
        before = snapshot(self.state)
        out = self.seeded(self.run_seed(), "unchanged")
        self.assertEqual(out["written"], 0)
        self.assertEqual(snapshot(self.state), before)
        # A remount with a new ..data timestamp but the same bytes is still a no-op.
        self.mount(bundle_files(self.state), stamp="..2026_12_27_09_00_00.000000002")
        self.seeded(self.run_seed(), "unchanged")
        self.assertEqual(snapshot(self.state), before)

    def test_changed_bundle_rewrites_replace_and_keeps_seed_once(self):
        self.mount(bundle_files(self.state))
        self.seeded(self.run_seed())
        runtime_warmup = compact({"version": 1, "accounts": {"1700000000000000001": {"aged": True, "day_reads": 99}}})
        with open(os.path.join(self.state, "x-warmup.json"), "wb") as f:
            f.write(runtime_warmup)
        with open(os.path.join(self.state, "accounts-mode"), "wb") as f:
            f.write(b"local\n")
        new_proxy = b"http://synthetic-proxy-user:synthetic-proxy-pass@q.example:1080\n"
        reads = compact({"Accounts": {}})
        files = bundle_files(self.state, proxy=new_proxy, warmup=compact({"version": 1, "accounts": {}}),
                             extra=[("x-reads.json", "x-reads.json", reads, "seed-once")])
        files[1] = (files[1][0], files[1][1], reddit_session(1, "synthetic-reddit-token-01-rotated"), "replace")
        self.mount(files)
        out = self.seeded(self.run_seed())
        self.assertEqual(out["kept"], 3)  # x-identities, reddit-identities, x-warmup
        self.assertEqual(self.read("accounts-mode"), b"managed\n")
        self.assertEqual(self.read("web-egress-proxy"), new_proxy)
        self.assertEqual(self.read("accounts/reddit_read-r01/session.json"), files[1][2])
        self.assertEqual(self.read("x-warmup.json"), runtime_warmup)
        self.assertEqual(self.read("x-reads.json"), reads)  # seed-once and absent: written
        self.assertEqual(self.read(".seed-bundle"), sha(make_manifest(files, self.state)).encode() + b"\n")

    def test_removes_stale_account_dirs(self):
        self.mount(bundle_files(self.state, reddit=(1, 2)))
        self.seeded(self.run_seed())
        newer = os.path.join(self.state, "accounts", "x_read-x01", "generation-" + "cd" * 24)
        os.mkdir(newer, 0o700)  # the node's refreshed generation of a kept account
        with open(os.path.join(newer, "session.json"), "wb") as f:
            f.write(b"{}")
        self.mount(bundle_files(self.state, reddit=(1,)))
        out = self.seeded(self.run_seed())
        self.assertEqual(out["accounts_removed"], 1)
        self.assertEqual(sorted(os.listdir(os.path.join(self.state, "accounts"))),
                         ["reddit_read-r01", "x_read-x01"])
        self.assertTrue(os.path.isfile(os.path.join(newer, "session.json")))

    def test_runtime_files_untouched(self):
        os.mkdir(self.state, 0o700)
        runtime = {"attempts/journal": b"j", "attempts/.lock": b"", "web-runtime/manifest.json": b"w",
                   "web-browser/dom/x": b"d", "web-browser-bin/chrome": b"c", "status.json": b"{}",
                   "identity.json": b'{"node":"synthetic"}', "x-cooldowns.json": b"{}", "notes.txt": b"n"}
        for rel, body in runtime.items():
            os.makedirs(os.path.dirname(os.path.join(self.state, rel)), mode=0o700, exist_ok=True)
            with open(os.path.join(self.state, rel), "wb") as f:
                f.write(body)
        before = {rel: v for rel, v in snapshot(self.state).items() if not rel.startswith("accounts")}
        self.mount(bundle_files(self.state))
        self.seeded(self.run_seed())
        self.mount(bundle_files(self.state, reddit=(1,)))
        self.seeded(self.run_seed())
        after = snapshot(self.state)
        for rel, v in before.items():
            self.assertEqual(after[rel], v, rel)

    def test_creates_state_dir_under_existing_parent_only(self):
        self.mount(bundle_files(self.state))
        self.assertFalse(os.path.exists(self.state))
        self.seeded(self.run_seed())
        shutil.rmtree(self.home)
        self.refused(self.run_seed(), "state_parent_missing")
        self.assertFalse(os.path.exists(self.home))

    def test_no_secret_in_output(self):
        self.mount(bundle_files(self.state))
        self.seeded(self.run_seed())
        self.seeded(self.run_seed(), "unchanged")
        files = bundle_files(self.state)
        self.mount(files, manifest=make_manifest(files, self.state).replace(sha(files[1][2]).encode(), b"0" * 64))
        self.refused(self.run_seed(), "sha256_mismatch")
        self.mount(bundle_files(self.state), shard="scarlett-supplier-1")
        self.refused(self.run_seed(), "shard_mismatch")
        for proc in self.runs:
            text = proc.stdout + proc.stderr
            for secret in SECRETS + ("p.example", "accounts/", "session", self.tmp, "reddit_read-r01"):
                self.assertNotIn(secret.encode(), text)


class RefusalTest(SeedCase):
    def assert_nothing_written(self):
        self.assertFalse(os.path.lexists(self.state) and os.listdir(self.state))

    def test_shard_mismatch(self):
        self.mount(bundle_files(self.state))
        self.refused(self.run_seed(pod="scarlett-supplier-1"), "shard_mismatch")
        self.refused(self.run_seed(pod=""), "shard_missing")
        self.assert_nothing_written()

    def test_shard_comes_from_the_workload_before_the_pod_name(self):
        # Two 1-replica StatefulSets: pod scarlett-supplier-0-0 seeds shard
        # scarlett-supplier-0, named by SCARLETT_SHARD or --shard.
        self.mount(bundle_files(self.state))
        self.refused(self.run_seed(pod="scarlett-supplier-0-0"), "shard_mismatch")
        self.refused(self.run_seed(pod="scarlett-supplier-0-0", env={"SCARLETT_SHARD": "scarlett-supplier-1"}), "shard_mismatch")
        self.assert_nothing_written()
        self.seeded(self.run_seed(pod="scarlett-supplier-0-0", env={"SCARLETT_SHARD": SHARD}))

    def test_shard_flag_wins_over_the_environment(self):
        self.mount(bundle_files(self.state))
        self.refused(self.run_seed(env={"SCARLETT_SHARD": SHARD}, args=["--shard", "scarlett-supplier-1"]), "shard_mismatch")
        self.seeded(self.run_seed(pod="x", env={"SCARLETT_SHARD": "y"}, args=["--shard", SHARD]))

    def test_state_dir_mismatch(self):
        self.mount(bundle_files(self.state), state="/var/lib/scarlett-node/state")
        self.refused(self.run_seed(), "state_dir_mismatch")
        self.mount(bundle_files(self.state))
        self.refused(self.run_seed(env={"SCARLETT_STATE_DIR": "/var/lib/scarlett-node/state"}), "state_env_mismatch")
        self.assert_nothing_written()

    def test_sha_mismatch(self):
        files = bundle_files(self.state)
        manifest = make_manifest(files, self.state)
        files[2] = (files[2][0], files[2][1], reddit_session(2, "synthetic-reddit-token-02-tampered"), "replace")
        self.mount(files, manifest=manifest)
        err = self.refused(self.run_seed(), "sha256_mismatch")
        self.assertEqual(err["index"], 2)
        self.assert_nothing_written()

    def bad_path(self, path, reason, policy="replace"):
        """A file entry with path appended to a sound manifest (its dirs untouched)."""
        files = bundle_files(self.state)
        manifest = json.loads(make_manifest(files, self.state))
        body = b"synthetic-proxy-pass"
        manifest["files"].append({"key": "extra", "path": path, "mode": "0600", "sha256": sha(body), "policy": policy})
        self.mount(files + [("extra", path, body, policy)], manifest=json.dumps(manifest).encode())
        self.refused(self.run_seed(), reason)
        self.assert_nothing_written()

    def test_bad_dirs(self):
        for path in ("../escape", "/etc", "accounts/..", "attempts", "web-runtime", "accounts/codex-a",
                     "accounts/x_read-x01/generation-abc", "accounts/x_read-x01/%s/deeper" % GEN):
            with self.subTest(path=path):
                files = bundle_files(self.state)
                manifest = json.loads(make_manifest(files, self.state))
                manifest["dirs"].append({"path": path, "mode": "0700"})
                self.mount(files, manifest=json.dumps(manifest).encode())
                self.refused(self.run_seed(), "invalid_dir")
                self.assert_nothing_written()

    def test_traversal(self):
        for path in ("../escape", "accounts/../../escape", "accounts/reddit_read-r01/../../x-warmup.json",
                     "/etc/passwd", "./accounts-mode", "accounts//reddit_read-r01/session.json"):
            with self.subTest(path=path):
                self.bad_path(path, "unsafe_path")

    def test_bad_path_shape(self):
        for path in ("identity.json", "status.json", "attempts/journal", "web-runtime/x", "manifest.json",
                     "accounts/codex-a/session.json", "accounts/reddit_read-r01/notes.json",
                     "accounts/x_read-x01/generation-abc/session.json", "accounts/x_read-x01/a/b/session.json",
                     "accounts/reddit_read-R01/session.json", ".seed-bundle"):
            with self.subTest(path=path):
                self.bad_path(path, "path_not_allowed")

    def test_policy_and_key_checks(self):
        files = bundle_files(self.state)
        files[-1] = (files[-1][0], files[-1][1], files[-1][2], "seed-once")  # a proxy must be replace
        self.mount(files)
        self.refused(self.run_seed(), "policy_mismatch")
        files = bundle_files(self.state)
        manifest = json.loads(make_manifest(files, self.state))
        manifest["files"][0]["key"] = "../accounts-mode"
        self.mount(files, manifest=json.dumps(manifest).encode())
        self.refused(self.run_seed(), "unsafe_key")
        self.assert_nothing_written()

    def test_accounts_json_must_match_the_bundle(self):
        files = bundle_files(self.state)
        files = [f for f in files if f[0] != "session.reddit_read-r02.json"]
        self.mount(files)
        self.refused(self.run_seed(), "accounts_path_not_in_bundle")
        self.assert_nothing_written()

    def test_symlinked_state_dir(self):
        elsewhere = os.path.join(self.tmp, "elsewhere")
        os.mkdir(elsewhere, 0o700)
        os.symlink(elsewhere, self.state)
        self.mount(bundle_files(self.state))
        self.refused(self.run_seed(), "state_not_a_directory")
        self.assertEqual(os.listdir(elsewhere), [])

    def test_symlinked_target(self):
        self.mount(bundle_files(self.state))
        os.mkdir(self.state, 0o700)
        outside = os.path.join(self.tmp, "outside")
        with open(outside, "wb") as f:
            f.write(b"untouched")
        os.symlink(outside, os.path.join(self.state, "x-warmup.json"))
        self.refused(self.run_seed(), "target_not_a_file")
        with open(outside, "rb") as f:
            self.assertEqual(f.read(), b"untouched")
        self.assertFalse(os.path.exists(os.path.join(self.state, ".seed-bundle")))
        # Checked before any write: accounts-mode precedes x-warmup.json in the manifest.
        self.assertFalse(os.path.exists(os.path.join(self.state, "accounts-mode")))

    def test_symlinked_account_dir(self):
        self.mount(bundle_files(self.state))
        os.makedirs(os.path.join(self.state, "accounts"), 0o700)
        elsewhere = os.path.join(self.tmp, "elsewhere")
        os.mkdir(elsewhere, 0o700)
        os.symlink(elsewhere, os.path.join(self.state, "accounts", "reddit_read-r01"))
        self.refused(self.run_seed(), "dir_not_a_directory")
        self.assertEqual(os.listdir(elsewhere), [])

    def test_symlinked_marker(self):
        self.mount(bundle_files(self.state))
        os.mkdir(self.state, 0o700)
        os.symlink("/dev/null", os.path.join(self.state, ".seed-bundle"))
        self.refused(self.run_seed(), "marker_not_a_file")


class PathShapeTest(unittest.TestCase):
    def test_classify(self):
        self.assertEqual(seed.classify("accounts/reddit_read-r01/session.json"), "session")
        self.assertEqual(seed.classify("accounts/x_read-x01/%s/session.json" % GEN), "session")
        self.assertEqual(seed.classify("accounts-mode"), "replace")
        self.assertEqual(seed.classify("x-warmup.json"), "seed-once")
        self.assertEqual(seed.classify("reddit-egress-proxy.second"), "replace")
        for bad in ("", "identity.json", "accounts/x_read-x01/session.json/..", "C:\\x"):
            with self.subTest(path=bad), self.assertRaises(seed.Refuse):
                seed.classify(bad)


def sealer_path():
    repo = os.environ.get("K8S_CONTROL_REPO", "")
    path = os.path.join(repo, "baremetal", "eu-prod", "seal-mac-scarlett-supplier.py")
    return path if repo and os.path.isfile(path) else None


@unittest.skipUnless(sealer_path(), "K8S_CONTROL_REPO names no checkout with seal-mac-scarlett-supplier.py")
class SealerInteropTest(SeedCase):
    """A shard built by the real sealer's Builder seeds cleanly: both sides agree."""

    def test_sealer_shard_seeds(self):
        sealer = load_module("seal_mac_scarlett_supplier", sealer_path())
        mac = os.path.join(self.tmp, "mac")
        accounts = []
        for i in (1, 2):
            raw = reddit_session(i)
            a = sealer.Account("reddit_read", "managed", "r%02d" % i, os.path.join(mac, "unused"), raw, 1)
            a.id, (a.fields, why) = a.orig_id, sealer.parse_session("reddit_read", raw)
            self.assertIsNone(why)
            a.identity = {"id": "t2_synth%02d" % i, "username": "synthetic-user-%02d" % i, "stamp": sha(raw)}
            accounts.append(a)
        raw = x_session(1)
        a = sealer.Account("x_read", "managed", "x01", os.path.join(mac, "unused"), raw, 2)
        a.id, (a.fields, why), a.subpath = "x01", sealer.parse_session("x_read", raw), GEN + "/session.json"
        self.assertIsNone(why)
        a.identity = {"id": "1700000000000000001", "username": "synthx01", "stamp": sha(raw)}
        accounts.append(a)
        proxy = b"http://synthetic-proxy-user:synthetic-proxy-pass@p.example:1080\n"
        sources = {"x-warmup.json": {"version": 1, "accounts": {"1700000000000000001": {"aged": True}}},
                   "x-cooldowns.json": {}, "account-health.json": {"reddit_read:r01": {"ok": True}},
                   "x-reads.json": {"Accounts": {}}, "web-egress-proxy": proxy, "x-egress-proxy": proxy,
                   "reddit-egress-proxy": proxy}
        secret, _, counts = sealer.Builder(mac, self.state, sources, RUN_ID).build(SHARD, accounts)
        data, in_data = {}, False
        for line in secret.decode().splitlines():
            if line == "data:":
                in_data = True
            elif in_data:
                key, value = line.strip().split(": ", 1)
                data[key] = base64.b64decode(value)
        mount_secret(self.shard, data)
        manifest = json.loads(data["manifest.json"])
        out = self.seeded(self.run_seed())
        self.assertEqual(out["manifest_sha256"], counts["manifest_sha256"])
        self.assertEqual(out["run_id"], RUN_ID)
        self.assertEqual(out["files"], len(manifest["files"]))
        for f in manifest["files"]:
            self.assertEqual(self.read(f["path"]), data[f["key"]], f["path"])
        self.assertEqual(self.read("accounts/x_read-x01/%s/session.json" % GEN), x_session(1))
        registry = json.loads(self.read("accounts.json"))
        self.assertEqual({e["path"] for e in registry["accounts"]},
                         {self.state + "/" + f["path"] for f in manifest["files"] if f["path"].startswith("accounts/")})
        self.seeded(self.run_seed(), "unchanged")


if __name__ == "__main__":
    unittest.main()
