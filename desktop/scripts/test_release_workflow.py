"""Release-script contracts, including fail-closed assembly before signing.

The Camp desktop release lane's scripts (k8s-control#4710) run here against
synthetic trees: stub tools on PATH stand in for the compilers, the signers and
the lane's hosts, so no key, compiler or network is needed.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / 'desktop' / 'scripts'
CAMP_MAC = SCRIPTS / 'camp-mac-release.sh'
CAMP_WINDOWS = SCRIPTS / 'camp-windows-release.ps1'
CAMP_LINUX = SCRIPTS / 'camp-linux-assemble.sh'
CAMP_LINUX_RELEASE = SCRIPTS / 'camp-linux-release.sh'
CAMP_CONTRACT = SCRIPTS / 'camp-release.json'
VERSION = json.loads((ROOT / 'desktop' / 'src-tauri' / 'tauri.conf.json').read_text(encoding='utf-8'))['version']
RUST_CHANNEL = re.search(r'(?m)^channel = "([0-9.]+)"$',
                         (ROOT / 'desktop' / 'src-tauri' / 'rust-toolchain.toml').read_text(encoding='utf-8')).group(1)
BASH = shutil.which('bash')

# Root's gate on camp-mac-1 (em's Q6 gate: root fullmatches each line in the last
# MiB of its build log), copied verbatim from k8s-control's ROOT_GATE_FILE;
# test_gate_regexes_are_roots keeps the copies equal.
ROOT_GATE_FILE = 'baremetal/camp/mac-runner/libexec/scarlett-sign/camp_scarlett_release.py'
GATE_LINE = re.compile(r'camp-gate: desktop/src-tauri cargo-(check|test) passed ([0-9a-f]{40})')
GATE_TOOLCHAIN = re.compile(r'camp-gate: toolchain (rustc [0-9]+\.[0-9]+\.[0-9]+[ -~]{0,100})')
# k8s-control manifests/capybara-runner/delivery/win-runner.mjs RELEASE_ARTIFACT:
# everything the Windows lane may leave in OUTPUT_DIR.
RELEASE_ARTIFACT = re.compile(r'signed-windows-amd64/[A-Za-z0-9][A-Za-z0-9._-]{0,127}')
LANE_PROVENANCE = 'camp://capybara-delivery/desktop-release-20261226-120000-0123abcd'
HEAD = 'ab' * 20
SYSTEM_TOOLS = ('sed', 'grep', 'cp', 'mkdir', 'rm', 'ls', 'sort', 'tr', 'cat', 'chmod', 'dirname', 'mktemp', 'touch')
SYNTHETIC_SECRET = 'synthetic-value-never-printed-4710'


def write_tool(directory, name, text):
    path = Path(directory) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o755)
    return path


def system_bin(folder):
    """Only plain system tools: no real cargo, rustc, rustup, node, go or git is found."""
    directory = Path(folder) / 'sysbin'
    directory.mkdir()
    for name in SYSTEM_TOOLS:
        found = shutil.which(name)
        if found:
            (directory / name).symlink_to(found)
    return directory


def call_lines(path):
    return Path(path).read_text().splitlines() if Path(path).exists() else []


def here_string(name):
    """A literal here-string ($name = @' ... '@) from camp-windows-release.ps1."""
    text = CAMP_WINDOWS.read_text(encoding='utf-8')
    match = re.search(r"(?ms)^[ \t]*\$%s = @'\r?\n(.*?)\r?\n'@$" % re.escape(name), text)
    if not match:
        raise AssertionError('camp-windows-release.ps1 has no here-string $' + name)
    return match.group(1) + '\n'


def lane_block():
    """camp-windows-release.ps1, and where its lane-mode block starts and ends."""
    text = CAMP_WINDOWS.read_text(encoding='utf-8')
    start = text.index("if ($env:CAMP_WIN_LANE -eq '1') {")
    end = text.index('\n}\n\nif (-not $env:RELEASE_VERSION)', start)
    return text, start, end


def fake_pe(payload, magic=0x20b):
    """A PE header with an empty certificate table (data directory 4), then payload."""
    pe, optional = 0x80, 0x80 + 24
    directories = optional + (112 if magic == 0x20b else 96)
    data = bytearray(directories + 16 * 8)
    data[0:2] = b'MZ'
    struct.pack_into('<I', data, 0x3c, pe)
    data[pe:pe + 4] = b'PE\0\0'
    struct.pack_into('<H', data, optional, magic)
    return bytes(data) + payload


def sha256(data):
    return hashlib.sha256(data).hexdigest()


# camp-mac-release.sh on a synthetic Mac: the lane's tools as stubs that record
# their calls. arch flips `uname -m` the way Rosetta does.
STUB_PYTHON = r'''#!/bin/sh
printf 'python3 %s %s\n' "$2" "$3" >> "$CALLS"
'''
MAC_STUBS = {
    'python3': STUB_PYTHON,
    'git': r'''#!/bin/sh
case "$1" in
  rev-parse) printf '%s\n' "$FAKE_HEAD" ;;
  status) printf 'git status\n' >> "$CALLS"; printf '%s' "${FAKE_GIT_STATUS:-}" ;;
  *) exit 97 ;;
esac
''',
    'uname': r'''#!/bin/sh
[ "$1" = -m ] && printf '%s\n' "$FAKE_UNAME"
''',
    'arch': r'''#!/bin/sh
printf 'arch %s\n' "$1" >> "$CALLS"
[ "$1" = -x86_64 ] || exit 96
shift
FAKE_UNAME=x86_64 exec "$@"
''',
    'node': r'''#!/bin/sh
[ "$1" = -p ] && printf '%s\n' "$FAKE_NODE_ARCH"
''',
    'go': r'''#!/bin/sh
[ "$1" = env ] && printf '%s\n' "$FAKE_GO_ARCH"
''',
    'npm': r'''#!/bin/sh
printf 'npm %s\n' "$*" >> "$CALLS"
case "$*" in
  "run tauri build -- "*)
    for triple; do :; done
    app="src-tauri/target/$triple/release/bundle/macos/Scarlett Node.app/Contents/MacOS"
    mkdir -p "$app"
    printf 'app\n' > "$app/scarlett-node-desktop" ;;
esac
''',
    'ditto': r'''#!/bin/sh
printf 'ditto %s %s\n' "$1" "$2" >> "$CALLS"
[ "$1" = --norsrc ] && [ "$2" = --noextattr ] || exit 95
cp -R "$3" "$4"
''',
    'sudo': "#!/bin/sh\nprintf 'FORBIDDEN sudo\\n' >> \"$CALLS\"\n",
    'security': "#!/bin/sh\nprintf 'FORBIDDEN security\\n' >> \"$CALLS\"\n",
    'codesign': "#!/bin/sh\nprintf 'FORBIDDEN codesign\\n' >> \"$CALLS\"\n",
}
MAC_KIT_RUSTC = r'''#!/bin/sh
case "$1" in
  --version) printf 'rustc 1.95.0 (59807616e 2026-04-14)\n' ;;
  -vV) printf 'rustc 1.95.0\nhost: %s\n' "$FAKE_RUST_HOST" ;;
  --print) cd "$(dirname "$0")/.." && pwd ;;
  *) printf 'rustc %s\n' "$*" >> "$CALLS" ;;
esac
'''
MAC_KIT_CARGO = r'''#!/bin/sh
printf 'cargo %s\n' "$*" >> "$CALLS"
printf '%s\n' "$0" >> "$CARGO_PATHS"
case "$1" in test) exit "${FAKE_CARGO_TEST_EXIT:-0}" ;; esac
'''
MAC_RUNTIME = r'''#!/bin/sh
printf 'build-complete-runtime %s\n' "$1" >> "$CALLS"
cargo +1.95 build --release --locked --manifest-path prover/Cargo.toml || exit 1
rustc +1.95 -vV > /dev/null || exit 1
cargo +nightly build 2> /dev/null
printf 'nightly %s\n' "$?" >> "$CALLS"
'''
MAC_PACKAGE = r'''#!/bin/sh
printf 'package.sh %s %s\n' "$1" "$(uname -m)" >> "$CALLS"
name="scarlett-node-$1-$FAKE_HEADLESS_PLATFORM.tar.gz"
mkdir -p "$2"
printf 'bundle\n' > "$2/$name"
printf 'sum  %s\n' "$name" > "$2/$name.sha256"
'''
MAC_TEST_INSTALL = r'''#!/bin/sh
printf 'test-install.sh %s\n' "$(uname -m)" >> "$CALLS"
'''
MAC_TOOLS = {
    'darwin-arm64': {'FAKE_NODE_ARCH': 'arm64', 'FAKE_GO_ARCH': 'arm64', 'FAKE_RUST_HOST': 'aarch64-apple-darwin'},
    'darwin-amd64': {'FAKE_NODE_ARCH': 'x64', 'FAKE_GO_ARCH': 'amd64', 'FAKE_RUST_HOST': 'x86_64-apple-darwin'},
}


def mac_fixture(folder, platform='darwin-arm64', tools=None):
    folder = Path(folder)
    tree = folder / 'tree'
    (tree / 'desktop' / 'src-tauri').mkdir(parents=True)
    script = tree / 'desktop' / 'scripts' / 'camp-mac-release.sh'
    script.parent.mkdir(parents=True)
    shutil.copy2(CAMP_MAC, script)
    shutil.copy2(ROOT / 'desktop' / 'src-tauri' / 'rust-toolchain.toml', tree / 'desktop' / 'src-tauri' / 'rust-toolchain.toml')
    write_tool(tree / 'desktop' / 'scripts', 'build-complete-runtime.sh', MAC_RUNTIME)
    write_tool(tree / 'scripts', 'package.sh', MAC_PACKAGE)
    write_tool(tree / 'scripts', 'test-install.sh', MAC_TEST_INSTALL)
    stubs = folder / 'stubs'
    for name, text in MAC_STUBS.items():
        write_tool(stubs, name, text)
    # The request's Rust kit, merged at the source (k8s-control#4709): one sysroot,
    # bin/rustc, bin/cargo and the platform's std, with bin/ on PATH.
    host = MAC_TOOLS[tools or platform]['FAKE_RUST_HOST']
    kit = folder / 'kit' / ('rust-1.95-' + host)
    write_tool(kit / 'bin', 'rustc', MAC_KIT_RUSTC)
    write_tool(kit / 'bin', 'cargo', MAC_KIT_CARGO)
    std = kit / 'lib' / 'rustlib' / host / 'lib'
    std.mkdir(parents=True)
    (std / 'libstd.rlib').write_text('std')
    out = folder / 'out'
    out.mkdir(mode=0o700)
    (folder / 'tmp').mkdir()
    env = {'PATH': '%s:%s:%s' % (stubs, kit / 'bin', system_bin(folder)), 'HOME': str(folder), 'TMPDIR': str(folder / 'tmp'),
           'LANG': 'C', 'RELEASE_VERSION': VERSION, 'RELEASE_PLATFORM': platform, 'RELEASE_REQUEST_ID': 'mac-release-test',
           'OUTPUT_DIR': str(out), 'CALLS': str(folder / 'calls'), 'CARGO_PATHS': str(folder / 'cargo-paths'), 'FAKE_HEAD': HEAD,
           'FAKE_UNAME': 'arm64', 'FAKE_HEADLESS_PLATFORM': platform, 'FAKE_RUST_KIT': str(kit)}
    env.update(MAC_TOOLS[tools or platform])
    return script, env


def run_bash(script, env, timeout=60):
    return subprocess.run([BASH, str(script)], env=env, capture_output=True, text=True, timeout=timeout)


def load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def windows_lane(folder):
    """A synthetic Windows release tree, the lane driver and a camp-sign-client.mjs stand-in."""
    folder = Path(folder)
    node = shutil.which('node')
    identities = json.loads((ROOT / 'desktop' / 'signing' / 'identities.json').read_text())
    desktop = folder / 'tree' / 'desktop'
    scripts = desktop / 'scripts'
    scripts.mkdir(parents=True)
    for name in ('sign-windows-bundle.py', 'signing_identities.py', 'updater_signatures.py', 'release-manifest.py'):
        shutil.copy2(SCRIPTS / name, scripts / name)
    shutil.copytree(ROOT / 'desktop' / 'signing', desktop / 'signing')
    (scripts / 'check-complete-bundle.py').write_text(
        'import json, os, sys\n'
        'open(os.environ["LANE_LOG"], "a").write(json.dumps({"check": sorted(os.listdir(sys.argv[1]))}) + "\\n")\n')
    root = desktop / 'src-tauri'
    runtime = {'codex/codex.exe': b'codex', 'browser-reader-NOTICES.txt': b'notices'}
    for path, data in runtime.items():
        (root / 'runtime' / path).parent.mkdir(parents=True, exist_ok=True)
        (root / 'runtime' / path).write_bytes(data)
    sidecars = {}
    (root / 'binaries').mkdir()
    for name in ('scarlett-node', 'scarlett-prover', 'open-agent-api'):
        sidecars[name] = fake_pe(name.encode())
        (root / 'binaries' / (name + '-x86_64-pc-windows-msvc.exe')).write_bytes(sidecars[name])
    (root / 'target' / 'release').mkdir(parents=True)
    (root / 'target' / 'release' / 'scarlett-node-desktop.exe').write_bytes(fake_pe(b'desktop'))
    (root / 'tauri.complete.generated.json').write_text('{}\n')
    components = {'schemaVersion': 1, 'target': 'x86_64-pc-windows-msvc', 'codexVersion': '0.159.2',
                  'claudeVersion': '2.1.286', 'modelApiVersion': '0.1.32',
                  'sidecars': [{'name': n, 'bytes': len(d), 'sha256': sha256(d)} for n, d in sidecars.items()],
                  'files': [{'path': p, 'bytes': len(d), 'sha256': sha256(d)} for p, d in sorted(runtime.items())]}
    (root / 'runtime' / 'COMPONENTS.json').write_text(json.dumps(components, indent=2) + '\n')
    pe32 = folder / 'pe32'
    pe32.write_bytes(fake_pe(b'nsis', 0x10b))
    # Tauri 2.12.1's NSIS step as far as signing goes: the app again (already
    # signed), NSIS's uninstaller in its temporary folder, then the installer.
    write_tool(desktop / 'node_modules' / '@tauri-apps' / 'cli', 'tauri.js', r'''
const fs = require('fs'), path = require('path'), cp = require('child_process');
const a = process.argv.slice(2);
if (a[0] === '--version') { console.log('tauri-cli 2.12.1'); process.exit(0); }
const configs = a.flatMap((x, i) => (x === '--config' ? [a[i + 1]] : []));
const sign = JSON.parse(fs.readFileSync(configs[1], 'utf8')).bundle.windows.signCommand;
fs.appendFileSync(process.env.LANE_LOG, JSON.stringify({ tauri: a, tmp: process.env.TMP, signCommand: sign }) + '\n');
const root = path.join(process.cwd(), 'src-tauri');
const run = (f) => { const r = cp.spawnSync(sign.cmd, sign.args.map((x) => (x === '%1' ? f : x)), { stdio: 'inherit' }); if (r.status !== 0) process.exit(1); };
run(path.join(root, 'target', 'release', 'scarlett-node-desktop.exe'));
const nst = path.join(process.env.TMP, 'nst1A2B.tmp');
fs.copyFileSync(process.env.FAKE_PE32, nst); run(nst); fs.rmSync(nst);
const nsis = path.join(root, 'target', 'release', 'bundle', 'nsis');
fs.mkdirSync(nsis, { recursive: true });
const installer = path.join(nsis, process.env.FAKE_INSTALLER);
fs.copyFileSync(process.env.FAKE_PE32, installer); run(installer);
''')
    # camp-sign-client.mjs's contract: sign unless already signed, in place.
    client = write_tool(folder / 'guest', 'camp-sign-client.mjs', r'''
import { appendFileSync, readFileSync, writeFileSync } from 'node:fs';
const file = process.argv[2];
appendFileSync(process.env.LANE_LOG, JSON.stringify({ sign: file, root: process.env.CAMP_SIGN_ROOT, preserved: process.env.CAMP_SIGN_PRESERVED }) + '\n');
if (process.env.FAKE_CLIENT_NOOP) process.exit(0);
const data = readFileSync(file);
const optional = data.readUInt32LE(0x3c) + 24;
const dirs = optional + (data.readUInt16LE(optional) === 0x20b ? 112 : 96);
if (data.readUInt32LE(dirs + 36) > 0) process.exit(0);
data.writeUInt32LE(data.length, dirs + 32);
data.writeUInt32LE(8, dirs + 36);
writeFileSync(file, Buffer.concat([data, Buffer.from('SIGNATUR')]));
''')
    driver = folder / 'driver' / 'camp-lane-driver.py'
    driver.parent.mkdir()
    driver.write_text(here_string('laneDriver'))
    log = folder / 'lane.log'
    out = folder / 'artifacts'
    out.mkdir()
    installer_name = 'Scarlett Node_%s_x64-setup.exe' % VERSION
    env = dict(os.environ, LANE_LOG=str(log), FAKE_PE32=str(pe32), FAKE_INSTALLER=installer_name,
               CAMP_SIGN_ROOT=str(root), CAMP_SIGN_PRESERVED=str(folder / 'preserved.jsonl'),
               TMPDIR=str(folder), TMP=str(folder), TEMP=str(folder))
    args = lambda output: [sys.executable, '-B', str(driver), 'sign', str(desktop), node, str(client), str(output), VERSION]  # noqa: E731
    return types.SimpleNamespace(**dict(locals()))


class ReleaseWorkflowTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which('bash'), 'Bash is required for the Linux assembler regression')
    def test_linux_assembler_stops_on_resolution_failure_and_forwards_success(self):
        with tempfile.TemporaryDirectory(prefix='scarlett assembler ') as temp:
            folder = Path(temp)
            binaries = folder / 'bin'
            binaries.mkdir()
            python = binaries / 'python3'
            python.write_text('''#!/bin/sh
printf '%s\\n' "$2" >> "$CALLS"
case "$2" in
  check-version) exit 0 ;;
  resolve-model-api-commit) printf '%s\\n' "$RESOLVED_COMMIT"; exit "$RESOLVE_EXIT" ;;
  assemble) printf '%s\\n' "$@" > "$ASSEMBLY_ARGS"; exit 0 ;;
  *) exit 99 ;;
esac
''')
            python.chmod(0o755)
            git = binaries / 'git'
            git.write_text('#!/bin/sh\nprintf called > "$GIT_MARKER"\nexit 98\n')
            git.chmod(0o755)
            calls = folder / 'calls'
            assembly = folder / 'assembly'
            marker = folder / 'git-called'
            env = {'PATH': str(binaries) + os.pathsep + os.defpath,
                   'RELEASE_VERSION': '0.1.30', 'NODE_COMMIT': 'a1' * 20,
                   'PROVENANCE_URI': 'camp://capybara-delivery/synthetic-test',
                   'INPUTS_DIR': str(folder / 'inputs'), 'OUTPUT_DIR': str(folder / 'output'),
                   'CALLS': str(calls), 'ASSEMBLY_ARGS': str(assembly), 'GIT_MARKER': str(marker),
                   'RESOLVED_COMMIT': 'c1' * 20, 'RESOLVE_EXIT': '17', 'TMPDIR': str(folder)}
            failed = subprocess.run([shutil.which('bash'), str(CAMP_LINUX)], env=env,
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(failed.returncode, 17, failed.stderr)
            self.assertEqual(calls.read_text().splitlines(), ['check-version', 'resolve-model-api-commit'])
            self.assertFalse(assembly.exists())
            self.assertFalse(marker.exists(), 'The assembler must not invoke git')
            calls.unlink()
            env['RESOLVE_EXIT'] = '0'
            passed = subprocess.run([shutil.which('bash'), str(CAMP_LINUX)], env=env,
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(passed.returncode, 0, passed.stderr)
            self.assertEqual(calls.read_text().splitlines(), ['check-version', 'resolve-model-api-commit', 'assemble'], passed.stdout + passed.stderr)
            args = assembly.read_text().splitlines()
            self.assertEqual(args[args.index('--model-api-commit') + 1], env['RESOLVED_COMMIT'])
            self.assertFalse(marker.exists(), 'The assembler must not invoke git')
            for platform in ['linux-amd64', 'darwin-arm64', 'darwin-amd64']:
                (folder / 'inputs' / ('headless-' + platform)).mkdir(parents=True)
            with_headless = subprocess.run([shutil.which('bash'), str(CAMP_LINUX)], env=env,
                                          capture_output=True, text=True, timeout=10)
            self.assertEqual(with_headless.returncode, 0, with_headless.stderr)
            args = assembly.read_text().splitlines()
            for platform in ['linux-amd64', 'darwin-arm64', 'darwin-amd64']:
                self.assertEqual(args[args.index('--headless-' + platform) + 1],
                                 str(folder / 'inputs' / ('headless-' + platform)))

    def test_zero_github_actions_workflows(self):
        self.assertFalse((ROOT / '.github' / 'workflows').exists(),
                         '.github/workflows must not exist; releases run through Camp native scripts')

    def test_camp_mac_release_contract(self):
        # Lane mode only (k8s-control#4710): root on camp-mac-1 signs, so this script builds.
        self.assertTrue(CAMP_MAC.is_file())
        self.assertTrue(os.access(CAMP_MAC, os.X_OK), 'camp-mac-release.sh must be executable')
        text = CAMP_MAC.read_text(encoding='utf-8')
        self.assertIn('release-manifest.py check-version "$RELEASE_VERSION"', text)
        self.assertIn('desktop/scripts/build-complete-runtime.sh "$NATIVE_PLATFORM"', text)
        self.assertIn('npm run tauri build -- --bundles app --no-sign --config src-tauri/tauri.complete.generated.json --target "$TRIPLE"', text)
        self.assertIn('cargo check --locked --manifest-path desktop/src-tauri/Cargo.toml\n', text)
        self.assertIn('cargo test --locked --manifest-path desktop/src-tauri/Cargo.toml -- --test-threads=4\n', text)
        self.assertIn('exec arch "-$ARCH" /bin/bash', text)
        self.assertIn('scripts/package.sh "$RELEASE_VERSION"', text)
        self.assertIn('scripts/test-install.sh', text)
        code = '\n'.join(line for line in text.splitlines() if not line.lstrip().startswith('#'))
        for absent in ('sudo', 'security ', 'codesign', 'import-macos-identity.sh', 'sign-macos-bundle.py',
                       '$SCARLETT_MAC_P12', '${SCARLETT_MAC_P12', 'hdiutil', 'SCARLETT_SIGNING_REHEARSAL',
                       'SCARLETT_SIGNING_IDENTITIES', 'npm pack', 'prepare-complete-bundle.mjs', 'ln '):
            with self.subTest(absent=absent):
                self.assertNotIn(absent, code)

    def test_camp_windows_release_contract(self):
        self.assertTrue(CAMP_WINDOWS.is_file())
        text = CAMP_WINDOWS.read_text(encoding='utf-8')
        self.assertIn('release-manifest.py check-version $env:RELEASE_VERSION', text)
        self.assertIn('desktop/scripts/build-complete-runtime.sh win32-x64', text)
        self.assertIn('npm run tauri build -- --no-bundle --config src-tauri/tauri.complete.generated.json', text)
        self.assertIn('& desktop/scripts/import-windows-identity.ps1 -Pfx $pfx -Thumbprint $pin', text)
        self.assertNotIn('Import-PfxCertificate -', text)
        self.assertNotIn('-Exportable', text.replace('without -Exportable', ''))
        self.assertIn("$env:SCARLETT_SIGNING_SCHEME = 'self-signed-stable'", text)
        self.assertIn('python desktop/scripts/sign-windows-bundle.py', text)
        self.assertIn('} finally {', text)
        self.assertIn('Remove-Item -LiteralPath $certPath -DeleteKey', text)
        self.assertIn("if ($identityImported -and (Test-Path -LiteralPath $certPath))", text)
        self.assertNotIn('SCARLETT_SIGNING_REHEARSAL', text)
        self.assertNotIn('SCARLETT_SIGNING_IDENTITIES', text)

    def test_camp_linux_assemble_contract(self):
        self.assertTrue(CAMP_LINUX.is_file())
        self.assertTrue(os.access(CAMP_LINUX, os.X_OK), 'camp-linux-assemble.sh must be executable')
        text = CAMP_LINUX.read_text(encoding='utf-8')
        self.assertIn('release-manifest.py check-version "$RELEASE_VERSION"', text)
        self.assertIn('MODEL_API_COMMIT="$(python3 desktop/scripts/release-manifest.py resolve-model-api-commit)"', text)
        self.assertNotIn('git ls-remote', text)
        self.assertIn('scripts/package.sh "$RELEASE_VERSION"', text)
        self.assertIn('scripts/test-install.sh', text)
        self.assertIn('npx --no-install tauri signer sign --app-version "$RELEASE_VERSION"', text)
        self.assertIn('release-manifest.py verify-signatures', text)
        self.assertIn('release-manifest.py assemble', text)
        self.assertIn('--workflow-run "$PROVENANCE_URI"', text)
        self.assertNotIn('SCARLETT_SIGNING_REHEARSAL', text)
        self.assertNotIn('SCARLETT_SIGNING_IDENTITIES', text)

    def test_keys_are_imported_without_export_or_trust(self):
        win_importer = (SCRIPTS / 'import-windows-identity.ps1').read_text(encoding='utf-8')
        self.assertIn('Import-PfxCertificate -FilePath $file -CertStoreLocation Cert:\\CurrentUser\\My -Password $password', win_importer)
        self.assertNotRegex(win_importer, r'(?m)^[^#\n]*Import-PfxCertificate[^\n]*-Exportable')
        self.assertIn("'Microsoft Software Key Storage Provider'", win_importer)
        self.assertIn('AllowPlaintextExport', win_importer)
        self.assertIn('-not $key.Key.IsMachineKey', win_importer)
        self.assertIn('Remove-Item -LiteralPath $Path -Force', win_importer)
        self.assertIn("'Cert:\\CurrentUser\\Root\\', 'Cert:\\LocalMachine\\Root\\'", win_importer)

        mac_importer = (SCRIPTS / 'import-macos-identity.sh').read_text(encoding='utf-8')
        self.assertIn('-T /usr/bin/codesign', mac_importer)
        self.assertIn('rm -P "$p12"', mac_importer)

        for path in sorted(SCRIPTS.glob('*')):
            if path.is_file() and path.suffix in ('.sh', '.ps1', '.py') and path.resolve() != Path(__file__).resolve():
                text = path.read_text(encoding='utf-8')
                with self.subTest(path=path.name):
                    self.assertNotIn('add-trusted-cert', text)
                    self.assertNotIn('Import-Certificate ', text)
                    self.assertNotRegex(text, r'(?i)CertStoreLocation\s+Cert:\\\w+\\Root')
                    self.assertNotIn('TAURI_SKIP_SIDECAR_SIGNATURE_CHECK', text)

    def test_rehearsal_scripts_preserve_security_contracts(self):
        script = (SCRIPTS / 'rehearse-windows-signing.ps1').read_text(encoding='utf-8')
        self.assertIn("& (Join-Path $scripts 'import-windows-identity.ps1') -Pfx $pfx -Thumbprint $sha1", script)
        self.assertIn("python (Join-Path $scripts 'sign-windows-bundle.py') $Desktop $evidence", script)
        self.assertIn("$env:SCARLETT_SIGNING_REHEARSAL = '1'", script)
        self.assertIn("'rsa_keygen_bits:3072'", script)
        for extension in ('basicConstraints = critical,CA:FALSE', 'keyUsage = critical,digitalSignature',
                          'extendedKeyUsage = critical,codeSigning'):
            self.assertIn(extension, script)
        self.assertIn("'pkcs12', '-export'", script)
        for option in ('-legacy', '-keypbe', '-certpbe', '-macalg'):
            self.assertNotIn("'%s'" % option, script)
        self.assertIn("$record.rehearsal -ne $true", script)
        self.assertIn("$record.trustResult -cne '0x800B0109'", script)
        self.assertIn('-DeleteKey', script)
        self.assertNotRegex(script, r'(?i)CertStoreLocation\s+Cert:\\\w+\\Root')

    # -- The desktop release lane (k8s-control#4710) ---------------------------

    def test_camp_release_contract(self):
        def unique(pairs):
            if len({k for k, _ in pairs}) != len(pairs):
                raise ValueError('camp-release.json repeats a key')
            return dict(pairs)
        contract = json.loads(CAMP_CONTRACT.read_text(encoding='utf-8'), object_pairs_hook=unique)
        self.assertEqual(list(contract), ['contract', 'version'])
        self.assertIs(type(contract['contract']), int)
        self.assertEqual(contract['contract'], 1)
        self.assertRegex(contract['version'], r'^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$')
        self.assertEqual(contract['version'], VERSION, 'camp-release.json and tauri.conf.json name one version')
        checked = subprocess.run([sys.executable, '-B', str(SCRIPTS / 'release-manifest.py'), 'check-version', contract['version']],
                                 capture_output=True, text=True, timeout=60)
        self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)

    def test_gate_regexes_are_roots(self):
        line = 'camp-gate: desktop/src-tauri cargo-test passed ' + HEAD
        self.assertEqual(GATE_LINE.fullmatch(line).groups(), ('test', HEAD))
        self.assertIsNone(GATE_LINE.fullmatch(line + ' '))
        self.assertTrue(GATE_TOOLCHAIN.fullmatch('camp-gate: toolchain rustc 1.95.0 (59807616e 2026-04-14)'))
        checkout = os.environ.get('K8S_CONTROL_DIR')
        if not checkout:
            self.skipTest('K8S_CONTROL_DIR names no k8s-control checkout to compare root\'s gate with')
        text = (Path(checkout) / ROOT_GATE_FILE).read_text(encoding='utf-8')
        for name, pattern in (('GATE_LINE', GATE_LINE), ('GATE_TOOLCHAIN', GATE_TOOLCHAIN)):
            with self.subTest(name=name):
                self.assertIn("%s = re.compile(r'%s')" % (name, pattern.pattern), text)

    @unittest.skipUnless(BASH, 'Bash is required for the macOS lane build')
    def test_camp_mac_release_builds_then_prints_roots_gate_last(self):
        with tempfile.TemporaryDirectory(prefix='scarlett mac lane ') as temp:
            folder = Path(temp)
            script, env = mac_fixture(folder)
            result = run_bash(script, env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(call_lines(env['CALLS']), [
                'python3 check-version ' + VERSION,
                'build-complete-runtime darwin-arm64',
                'cargo build --release --locked --manifest-path prover/Cargo.toml',
                'nightly 2',
                'npm --prefix desktop ci --ignore-scripts',
                'npm --prefix desktop run build',
                'git status',
                'cargo check --locked --manifest-path desktop/src-tauri/Cargo.toml',
                'cargo test --locked --manifest-path desktop/src-tauri/Cargo.toml -- --test-threads=4',
                'npm run tauri build -- --bundles app --no-sign --config src-tauri/tauri.complete.generated.json --target aarch64-apple-darwin',
                'ditto --norsrc --noextattr',
                'package.sh %s arm64' % VERSION,
                'test-install.sh arm64',
            ])
            # cargo ran from the kit's own sysroot, through the channel wrapper: the
            # script copies and merges no toolchain of its own.
            cargo_paths = call_lines(env['CARGO_PATHS'])
            self.assertEqual(cargo_paths, [str(Path(env['FAKE_RUST_KIT']) / 'bin' / 'cargo')] * 3)
            self.assertNotIn('RUST_KIT_ROOT', CAMP_MAC.read_text())
            out = Path(env['OUTPUT_DIR'])
            bundle = 'scarlett-node-%s-darwin-arm64.tar.gz' % VERSION
            self.assertEqual(sorted(os.listdir(out)), ['headless-darwin-arm64', 'unsigned-darwin-arm64'])
            self.assertEqual(sorted(os.listdir(out / 'headless-darwin-arm64')), [bundle, bundle + '.sha256'])
            self.assertEqual(os.listdir(out / 'unsigned-darwin-arm64'), ['Scarlett Node.app'])
            for path in out.rglob('*'):
                self.assertFalse(path.is_symlink(), path)
                if path.is_file():
                    self.assertEqual(path.stat().st_nlink, 1, path)
            lines = result.stdout.splitlines()
            check, test = GATE_LINE.fullmatch(lines[-3]), GATE_LINE.fullmatch(lines[-2])
            toolchain = GATE_TOOLCHAIN.fullmatch(lines[-1])
            self.assertEqual(check.groups(), ('check', HEAD), lines[-3:])
            self.assertEqual(test.groups(), ('test', HEAD), lines[-3:])
            self.assertEqual(toolchain.group(1), 'rustc 1.95.0 (59807616e 2026-04-14)')
            self.assertEqual(os.listdir(folder / 'tmp'), [], 'The build leaves no work folder')

    @unittest.skipUnless(BASH, 'Bash is required for the macOS lane build')
    def test_camp_mac_release_failed_gate_prints_no_gate_and_builds_nothing(self):
        with tempfile.TemporaryDirectory(prefix='scarlett mac lane ') as temp:
            script, env = mac_fixture(temp)
            env['FAKE_CARGO_TEST_EXIT'] = '101'
            result = run_bash(script, env)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn('camp-gate:', result.stdout + result.stderr)
            calls = call_lines(env['CALLS'])
            self.assertIn('cargo test --locked --manifest-path desktop/src-tauri/Cargo.toml -- --test-threads=4', calls)
            self.assertFalse([c for c in calls if c.startswith(('npm run tauri', 'package.sh'))], calls)
            self.assertEqual(os.listdir(env['OUTPUT_DIR']), [])
            # A changed tracked file stops the build before the gate.
            os.unlink(env['CALLS'])
            del env['FAKE_CARGO_TEST_EXIT']
            env['FAKE_GIT_STATUS'] = ' M desktop/src-tauri/src/lib.rs\n'
            changed = run_bash(script, env)
            self.assertEqual(changed.returncode, 1, changed.stderr)
            self.assertNotIn('camp-gate:', changed.stdout)
            self.assertFalse([c for c in call_lines(env['CALLS']) if c.startswith('cargo check')])

    @unittest.skipUnless(BASH, 'Bash is required for the macOS lane build')
    def test_camp_mac_release_refuses_signing_variables(self):
        with tempfile.TemporaryDirectory(prefix='scarlett mac lane ') as temp:
            script, env = mac_fixture(temp)
            p12 = Path(temp) / 'identity.p12'
            p12.write_text('synthetic')
            cases = [{'SCARLETT_MAC_P12_PATH': str(p12), 'SCARLETT_MAC_P12_PASSWORD': SYNTHETIC_SECRET},
                     {'SCARLETT_MAC_P12_BASE64': SYNTHETIC_SECRET, 'SCARLETT_MAC_P12_PASSWORD': SYNTHETIC_SECRET},
                     {'TAURI_SIGNING_PRIVATE_KEY': SYNTHETIC_SECRET}, {'APPLE_PASSWORD': SYNTHETIC_SECRET},
                     {'SCARLETT_WINDOWS_PFX_PASSWORD': SYNTHETIC_SECRET}, {'build_keychain': SYNTHETIC_SECRET}]
            for extra in cases:
                with self.subTest(names=sorted(extra)):
                    result = run_bash(script, dict(env, **extra))
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn('Refusing to start', result.stderr)
                    for name in extra:
                        self.assertIn(name, result.stderr)
                    self.assertNotIn(SYNTHETIC_SECRET, result.stdout + result.stderr)
                    self.assertEqual(call_lines(env['CALLS']), [], 'Nothing runs before the refusal')
            (Path(env['OUTPUT_DIR']) / 'left-over').write_text('x')
            self.assertEqual(run_bash(script, env).returncode, 2, 'OUTPUT_DIR must be empty')
            self.assertEqual(call_lines(env['CALLS']), [])

    @unittest.skipUnless(BASH, 'Bash is required for the macOS lane build')
    def test_camp_mac_release_builds_darwin_amd64_under_rosetta(self):
        with tempfile.TemporaryDirectory(prefix='scarlett mac lane ') as temp:
            script, env = mac_fixture(temp, 'darwin-amd64')
            result = run_bash(script, env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            calls = call_lines(env['CALLS'])
            self.assertEqual(calls[0], 'arch -x86_64')
            self.assertEqual(calls.count('arch -x86_64'), 1)
            self.assertIn('build-complete-runtime darwin-x64', calls)
            self.assertIn('npm run tauri build -- --bundles app --no-sign --config src-tauri/tauri.complete.generated.json --target x86_64-apple-darwin', calls)
            self.assertEqual(calls[-2:], ['package.sh %s x86_64' % VERSION, 'test-install.sh x86_64'])
            out = Path(env['OUTPUT_DIR'])
            self.assertEqual(sorted(os.listdir(out)), ['headless-darwin-amd64', 'unsigned-darwin-amd64'])
            self.assertEqual(GATE_LINE.fullmatch(result.stdout.splitlines()[-2]).groups(), ('test', HEAD))
            self.assertTrue(GATE_TOOLCHAIN.fullmatch(result.stdout.splitlines()[-1]))

    @unittest.skipUnless(BASH, 'Bash is required for the macOS lane build')
    def test_camp_mac_release_darwin_amd64_needs_x86_64_tools(self):
        with tempfile.TemporaryDirectory(prefix='scarlett mac lane ') as temp:
            script, env = mac_fixture(temp, 'darwin-amd64', tools='darwin-arm64')
            result = run_bash(script, env)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("the request's kits must be the x86_64 builds", result.stderr)
            self.assertFalse([c for c in call_lines(env['CALLS']) if c.startswith('build-complete-runtime')])
            self.assertEqual(os.listdir(env['OUTPUT_DIR']), [])

    @unittest.skipUnless(BASH, 'Bash is required for the Linux lane build')
    def test_camp_linux_release_builds_exactly_the_headless_bundle(self):
        self.assertTrue(os.access(CAMP_LINUX_RELEASE, os.X_OK), 'camp-linux-release.sh must be executable')
        with tempfile.TemporaryDirectory(prefix='scarlett linux lane ') as temp:
            folder = Path(temp)
            tree = folder / 'tree'
            script = tree / 'desktop' / 'scripts' / 'camp-linux-release.sh'
            script.parent.mkdir(parents=True)
            shutil.copy2(CAMP_LINUX_RELEASE, script)
            write_tool(tree / 'scripts', 'package.sh', r'''#!/bin/sh
printf 'package.sh %s %s\n' "$1" "$2" >> "$CALLS"
name="scarlett-node-$1-linux-amd64.tar.gz"
mkdir -p "$2"
printf 'bundle\n' > "$2/$name"
printf 'sum  %s\n' "$name" > "$2/$name.sha256"
[ -z "$FAKE_EXTRA" ] || printf 'x\n' > "$2/extra"
''')
            write_tool(tree / 'scripts', 'test-install.sh', r'''#!/bin/sh
printf 'test-install.sh %s\n' "$1" >> "$CALLS"
''')
            stubs = folder / 'stubs'
            write_tool(stubs, 'python3', STUB_PYTHON)
            write_tool(stubs, 'git', '#!/bin/sh\nprintf called > "$GIT_MARKER"\nexit 98\n')
            out = tree / '.camp-out'
            env = {'PATH': '%s:%s' % (stubs, system_bin(folder)), 'TMPDIR': str(folder), 'HOME': str(folder),
                   'RELEASE_VERSION': VERSION, 'NODE_COMMIT': 'cd' * 20, 'OUTPUT_DIR': str(out),
                   'CALLS': str(folder / 'calls'), 'GIT_MARKER': str(folder / 'git-called')}
            result = run_bash(script, env)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            bundle = 'scarlett-node-%s-linux-amd64.tar.gz' % VERSION
            self.assertEqual(sorted(os.listdir(out)), [bundle, bundle + '.sha256'])
            self.assertEqual(call_lines(env['CALLS']), ['python3 check-version ' + VERSION,
                                                        'package.sh %s %s' % (VERSION, out), 'test-install.sh %s' % out])
            self.assertFalse((folder / 'git-called').exists(), 'The Linux build never runs git')
            for extra in ({'NODE_COMMIT': 'HEAD'}, {'OUTPUT_DIR': 'relative'},
                          {'TAURI_SIGNING_PRIVATE_KEY': SYNTHETIC_SECRET}, {}):
                with self.subTest(extra=sorted(extra) or 'non-empty OUTPUT_DIR'):
                    os.unlink(env['CALLS'])
                    refused = run_bash(script, dict(env, **extra))
                    self.assertEqual(refused.returncode, 2, refused.stderr)
                    self.assertNotIn(SYNTHETIC_SECRET, refused.stdout + refused.stderr)
                    self.assertFalse(Path(env['CALLS']).exists(), 'Nothing runs before the refusal')
                    Path(env['CALLS']).write_text('')
            shutil.rmtree(out)
            self.assertEqual(run_bash(script, dict(env, FAKE_EXTRA='1')).returncode, 1,
                             'OUTPUT_DIR holds exactly the bundle and its .sha256')

    def lane_assembler(self, folder):
        """camp-linux-assemble.sh as the helper's assemble build runs it, with stub tools."""
        binaries = folder / 'bin'
        write_tool(binaries, 'python3', r'''#!/bin/sh
printf '%s\n' "$2" >> "$CALLS"
case "$2" in
  check-version|verify-signatures) exit 0 ;;
  resolve-model-api-commit) printf '%s\n' "$RESOLVED_COMMIT" ;;
  assemble) printf '%s\n' "$@" > "$ASSEMBLY_ARGS" ;;
  *) exit 99 ;;
esac
''')
        write_tool(binaries, 'npx', '#!/bin/sh\nprintf called > "$NPX_MARKER"\nexit 98\n')
        write_tool(binaries, 'git', '#!/bin/sh\nprintf called > "$NPX_MARKER"\nexit 98\n')
        inputs = folder / 'inputs' / 'inputs'
        for name in ('signed-darwin-arm64', 'signed-darwin-amd64', 'signed-windows-amd64',
                     'headless-linux-amd64', 'headless-darwin-arm64', 'headless-darwin-amd64'):
            (inputs / name).mkdir(parents=True)
        signatures = folder / 'inputs' / 'updater-signatures'
        signatures.mkdir()
        return {'PATH': str(binaries) + os.pathsep + os.defpath, 'TMPDIR': str(folder),
                'RELEASE_VERSION': VERSION, 'NODE_COMMIT': 'a1' * 20, 'PROVENANCE_URI': LANE_PROVENANCE,
                'INPUTS_DIR': str(inputs), 'UPDATER_SIGNATURES_DIR': str(signatures),
                'OUTPUT_DIR': str(folder / 'tree' / '.camp-out'), 'CALLS': str(folder / 'calls'),
                'ASSEMBLY_ARGS': str(folder / 'assembly'), 'NPX_MARKER': str(folder / 'npx-called'),
                'RESOLVED_COMMIT': 'c1' * 20}

    @unittest.skipUnless(BASH, 'Bash is required for the Linux assembler')
    def test_linux_assembler_lane_requires_updater_signatures(self):
        with tempfile.TemporaryDirectory(prefix='scarlett assembler ') as temp:
            folder = Path(temp)
            env = self.lane_assembler(folder)
            for change in ({'UPDATER_SIGNATURES_DIR': None}, {'UPDATER_SIGNATURES_DIR': ''},
                           {'UPDATER_SIGNATURES_DIR': 'relative'}, {'UPDATER_SIGNATURES_DIR': str(folder / 'missing')},
                           {'TAURI_SIGNING_PRIVATE_KEY': SYNTHETIC_SECRET, 'TAURI_SIGNING_PRIVATE_KEY_PASSWORD': SYNTHETIC_SECRET},
                           {'BUILD_HEADLESS_LINUX': '1'}, {'INPUTS_DIR': str(folder / 'inputs')},
                           # The helper's signatures make it lane mode whatever the run is called.
                           {'PROVENANCE_URI': 'camp://capybara-delivery/synthetic-test', 'TAURI_SIGNING_PRIVATE_KEY': SYNTHETIC_SECRET}):
                with self.subTest(change=sorted(change)):
                    run_env = {k: v for k, v in dict(env, **change).items() if v is not None}
                    result = subprocess.run([BASH, str(CAMP_LINUX)], env=run_env, capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                    self.assertFalse(Path(env['CALLS']).exists(), 'Nothing runs before the refusal')
                    self.assertFalse(Path(env['ASSEMBLY_ARGS']).exists())
                    self.assertFalse(Path(env['NPX_MARKER']).exists(), 'Lane mode reads no key and signs nothing')
                    self.assertNotIn(SYNTHETIC_SECRET, result.stdout + result.stderr)
            missing = subprocess.run([BASH, str(CAMP_LINUX)], env={k: v for k, v in env.items() if k != 'UPDATER_SIGNATURES_DIR'},
                                     capture_output=True, text=True, timeout=10)
            self.assertIn('UPDATER_SIGNATURES_DIR', missing.stderr)

    @unittest.skipUnless(BASH, 'Bash is required for the Linux assembler')
    def test_linux_assembler_lane_assembles_with_the_helpers_signatures(self):
        with tempfile.TemporaryDirectory(prefix='scarlett assembler ') as temp:
            env = self.lane_assembler(Path(temp))
            result = subprocess.run([BASH, str(CAMP_LINUX)], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(call_lines(env['CALLS']), ['check-version', 'resolve-model-api-commit', 'verify-signatures', 'assemble'])
            self.assertFalse(Path(env['NPX_MARKER']).exists())
            args = call_lines(env['ASSEMBLY_ARGS'])
            value = lambda flag: args[args.index(flag) + 1]  # noqa: E731
            self.assertEqual(value('--signatures'), env['UPDATER_SIGNATURES_DIR'])
            self.assertEqual(value('--workflow-run'), LANE_PROVENANCE)
            self.assertEqual(value('--channel'), 'stable')
            self.assertEqual(value('--node-commit'), env['NODE_COMMIT'])
            self.assertEqual(value('--model-api-commit'), env['RESOLVED_COMMIT'])
            self.assertEqual(value('--output'), env['OUTPUT_DIR'])
            for platform in ('linux-amd64', 'darwin-arm64', 'darwin-amd64'):
                self.assertEqual(value('--headless-' + platform), str(Path(env['INPUTS_DIR']) / ('headless-' + platform)))
            for platform in ('darwin-arm64', 'darwin-amd64', 'windows-amd64'):
                self.assertEqual(value('--' + platform), str(Path(env['INPUTS_DIR']) / ('signed-' + platform)))

    def test_camp_windows_lane_runs_first_and_holds_no_key(self):
        text, start, end = lane_block()
        block = text[start:end]
        self.assertLess(text.index("$ErrorActionPreference = 'Stop'"), start)
        self.assertLess(end, text.index("if (-not $env:SCARLETT_WINDOWS_PFX_PASSWORD)"))
        self.assertEqual(text[:start].count('\n$'), 1, 'Only $ErrorActionPreference runs before the lane check')
        refusal = block.index('exit 2')
        self.assertLess(refusal, min(block.index(c) for c in ('python ', '& ', 'Push-Location', 'New-Item')),
                        'The refusal comes before any command')
        code = '\n'.join(line for line in block.splitlines() if not line.lstrip().startswith('#'))
        for absent in ('import-windows-identity', 'Cert:\\', '-DeleteKey', 'sign-windows-file.ps1', '$env:SCARLETT_WINDOWS_PFX',
                       'SCARLETT_SIGNING_SCHEME =', 'signtool', 'check-windows-install.ps1 -', 'sign-windows-bundle.py $'):
            with self.subTest(absent=absent):
                self.assertNotIn(absent, code)
        self.assertIn('if (-not $env:OUTPUT_DIR) { $env:OUTPUT_DIR = $env:ARTIFACTS }', block)
        self.assertEqual([b.rstrip() for b in re.findall(r'npm run tauri build[^\n}]*', block)],
                         ['npm run tauri build -- --no-bundle --config src-tauri/tauri.complete.generated.json'])
        # Every native step is judged by its exit code (Windows PowerShell and stderr).
        self.assertIn("$ErrorActionPreference = 'Continue'\n", block)
        # sec L1 on #153: a step whose native command never ran is a failure, never the step before's 0.
        self.assertIn("        $global:LASTEXITCODE = 1\n        & $Step\n        if ($LASTEXITCODE -ne 0)", block)
        # sec L2 on #153: CAMP_SIGN_ROOT is an absolute path, never one GetFullPath resolves against the working folder.
        self.assertIn("-not [System.IO.Path]::IsPathRooted($env:CAMP_SIGN_ROOT) -or [System.IO.Path]::GetFullPath($env:CAMP_SIGN_ROOT)", block)
        self.assertIn('$client = $env:CAMP_WIN_SIGN_CLIENT', block)
        self.assertIn('$acceptClient = $env:CAMP_WIN_ACCEPT_CLIENT', block)
        self.assertLess(block.index("throw 'CAMP_WIN_ACCEPT_CLIENT must name the guest acceptance client'"), block.index('Push-Location'),
                        'A lane without the acceptance client stops before it builds')
        # The fixture check-windows-install.ps1 runs, built as the release CI builds it.
        self.assertIn("Invoke-LaneNative 'Building the x-login-runtime fixture' { go test -c -o $xLoginFixture ./internal/xloginruntime }", block)
        # Signing and packaging, then the installed acceptance of that installer, which
        # alone writes its evidence: the lane's last step (then exit 0: the next test).
        sign = block.index("{ python $driver sign (Join-Path $Root 'desktop') $node $client $env:OUTPUT_DIR $env:RELEASE_VERSION }")
        accept = block.index("{ python $driver accept (Join-Path $Root 'desktop') $node $acceptClient $env:OUTPUT_DIR $env:RELEASE_VERSION $xLoginFixture $head }")
        self.assertLess(sign, accept)
        self.assertRegex(block[accept:], r"^[^\n]*\n        Write-Output \('Camp Windows release ready in '[^\n]*\n    \} finally \{")
        # platform-smore's and sec-smore's B1 on #153: the block ends the script with 0, so it never falls through to the
        # PFX checks after it (test_camp_windows_lane_exits_0_and_never_reaches_the_pfx_path reads its statements).
        self.assertRegex(block, r"\n    \} finally \{\n(        [^\n]*\n)+    \}\n(    #[^\n]*\n)*    exit 0\n?$")
        self.assertNotIn('Installed acceptance needs an interactive Windows desktop', block)

    def test_camp_windows_lane_refuses_signing_variables_by_name(self):
        text, start, end = lane_block()
        pattern = re.compile(re.search(r"\$laneSecrets = '([^']+)'", text[start:end]).group(1))
        for name in ('SCARLETT_WINDOWS_PFX_PATH', 'SCARLETT_WINDOWS_PFX_BASE64', 'SCARLETT_WINDOWS_PFX_PASSWORD',
                     'scarlett_windows_pfx_password', 'SCARLETT_MAC_P12_PASSWORD', 'TAURI_SIGNING_PRIVATE_KEY',
                     'SCARLETT_WINDOWS_SIGNTOOL', 'SCARLETT_WINDOWS_PUBLISHER_THUMBPRINT', 'SCARLETT_SIGNING_SCHEME',
                     'SCARLETT_UPDATER_MINISIGN_KEY'):
            with self.subTest(name=name):
                self.assertTrue(pattern.search(name))
        # What win-runner.mjs gives the release, and what Windows adds, is no signing variable.
        for name in ('RELEASE_VERSION', 'RELEASE_PLATFORM', 'RELEASE_REQUEST_ID', 'CAMP_PROVENANCE', 'CAMP_RELEASE_ID',
                     'CAMP_RELEASE_COMMIT', 'PATH', 'TMPDIR', 'TEMP', 'TMP', 'ARTIFACTS', 'OUTPUT_DIR', 'CI', 'CAMP_WIN_LANE',
                     'CAMP_WIN_SIGN_CLIENT', 'CAMP_SIGN_ROOT', 'CAMP_SIGN_PRESERVED', 'CAMP_WIN_ACCEPT_CLIENT',
                     'CAMP_WIN_ACCEPTANCE', 'CAMP_WIN_ACCEPT_SOURCE', 'SystemRoot', 'windir', 'SystemDrive', 'PSModulePath',
                     'LOCALAPPDATA', 'APPDATA', 'USERPROFILE', 'ProgramFiles', 'ProgramFiles(x86)', 'ProgramData', 'OS',
                     'ComSpec', 'PATHEXT'):
            with self.subTest(name=name):
                self.assertIsNone(pattern.search(name))

    def test_camp_windows_lane_names_the_installer_for_the_release(self):
        with tempfile.TemporaryDirectory(prefix='scarlett-windows-lane-') as temp:
            driver = Path(temp) / 'camp_lane_driver.py'
            driver.write_text(here_string('laneDriver'))
            spec = importlib.util.spec_from_file_location('camp_lane_driver', driver)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        tauri = 'Scarlett Node_%s_x64-setup.exe' % VERSION
        name = module.lane_name(tauri, VERSION)
        self.assertEqual(name, 'Scarlett-Node-%s-windows-amd64.exe' % VERSION)
        self.assertTrue(RELEASE_ARTIFACT.fullmatch('signed-windows-amd64/' + name))
        self.assertTrue(RELEASE_ARTIFACT.fullmatch('signed-windows-amd64/COMPONENTS.json'))
        self.assertIsNone(RELEASE_ARTIFACT.fullmatch('signed-windows-amd64/' + tauri), "Tauri's own name has a space")
        for other in ('Scarlett Node_0.0.1_x64-setup.exe', 'Scarlett Node_%s_x64-setup.msi' % VERSION, 'setup.exe'):
            with self.subTest(other=other):
                with self.assertRaises(module.LaneFailure):
                    module.lane_name(other, VERSION)
        self.assertEqual(module.signing_config('C:\\camp\\node\\node.exe', 'C:\\camp\\guest\\camp-sign-client.mjs'),
                         {'bundle': {'targets': ['nsis'], 'windows': {'signCommand': {
                             'cmd': 'C:\\camp\\node\\node.exe', 'args': ['C:\\camp\\guest\\camp-sign-client.mjs', '%1']}}}})

    @unittest.skipUnless(shutil.which('node'), 'Node is required for the Windows lane driver')
    def test_camp_windows_lane_signs_through_the_client_then_packages(self):
        with tempfile.TemporaryDirectory(prefix='scarlett-windows-lane-') as temp:
            lane = windows_lane(temp)
            node, identities, folder, root, sidecars, components = (lane.node, lane.identities, lane.folder, lane.root,
                                                                    lane.sidecars, lane.components)
            client, log, out, installer_name, env, args = lane.client, lane.log, lane.out, lane.installer_name, lane.env, lane.args
            noop = subprocess.run(args(out), env=dict(env, FAKE_CLIENT_NOOP='1'), capture_output=True, text=True, timeout=120)
            self.assertEqual(noop.returncode, 1, noop.stdout + noop.stderr)
            self.assertIn('camp-win-sign returned no new signature for open-agent-api', noop.stderr)
            self.assertEqual(os.listdir(out), [])
            log.unlink()

            result = subprocess.run(args(out), env=env, capture_output=True, text=True, timeout=120)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            entries = [json.loads(line) for line in log.read_text().splitlines()]
            self.assertEqual([next(iter(e)) for e in entries],
                             ['check', 'sign', 'sign', 'sign', 'sign', 'check', 'tauri', 'sign', 'sign', 'sign'])
            desktop_exe = str(root / 'target' / 'release' / 'scarlett-node-desktop.exe')
            nsis_temp = root / 'target' / 'release' / 'nsis-signing-temp'
            installer = root / 'target' / 'release' / 'bundle' / 'nsis' / installer_name
            self.assertEqual([e['sign'] for e in entries if 'sign' in e],
                             [str(root / 'binaries' / (n + '-x86_64-pc-windows-msvc.exe')) for n in ('open-agent-api', 'scarlett-node', 'scarlett-prover')] +
                             [desktop_exe, desktop_exe, str(nsis_temp / 'nst1A2B.tmp'), str(installer)])
            for e in entries:
                if 'sign' in e:
                    self.assertEqual((e['root'], e['preserved']), (env['CAMP_SIGN_ROOT'], env['CAMP_SIGN_PRESERVED']))
            tauri = next(e for e in entries if 'tauri' in e)
            self.assertEqual(tauri['tauri'][:7], ['bundle', '--ci', '--bundles', 'nsis', '--no-binary-patching',
                                                  '--config', str(root / 'tauri.complete.generated.json')])
            self.assertEqual(tauri['signCommand'], {'cmd': node, 'args': [str(client), '%1']})
            self.assertEqual(tauri['tmp'], str(nsis_temp))
            self.assertFalse(nsis_temp.exists())
            self.assertEqual(os.listdir(out), ['signed-windows-amd64'])
            signed = out / 'signed-windows-amd64'
            names = sorted(os.listdir(signed))
            self.assertEqual(names, ['COMPONENTS.json', 'Scarlett-Node-%s-windows-amd64.exe' % VERSION])
            for name in names:
                self.assertTrue(RELEASE_ARTIFACT.fullmatch('signed-windows-amd64/' + name), name)
            self.assertEqual((signed / names[1]).read_bytes(), installer.read_bytes())
            self.assertTrue(installer.read_bytes().endswith(b'SIGNATUR'))
            final = json.loads((signed / 'COMPONENTS.json').read_text())
            self.assertEqual(final['releaseSigning'], {'scheme': 'self-signed-stable',
                                                       'publisherThumbprint': identities['windows']['sha1'].upper(),
                                                       'certificateSha256': identities['windows']['sha256'],
                                                       'vendorBytesPreserved': True})
            for entry in final['sidecars']:
                built = (root / 'binaries' / (entry['name'] + '-x86_64-pc-windows-msvc.exe')).read_bytes()
                self.assertEqual(entry['unsignedSha256'], sha256(sidecars[entry['name']]))
                self.assertEqual(entry['sha256'], sha256(built))
            self.assertEqual(final['files'], components['files'])

            fresh = folder / 'artifacts-again'
            again = subprocess.run(args(fresh), env=env, capture_output=True, text=True, timeout=120)
            self.assertEqual(again.returncode, 1, 'A signed build is never signed again')
            self.assertFalse(fresh.exists())

    @unittest.skipUnless(shutil.which('node'), 'Node is required for the Windows lane driver')
    def test_camp_windows_lane_accepts_in_the_desktop_session_then_writes_evidence(self):
        with tempfile.TemporaryDirectory(prefix='scarlett-windows-lane-') as temp:
            lane = windows_lane(temp)
            folder, root, out, env = lane.folder, lane.root, lane.out, lane.env
            signed_run = subprocess.run(lane.args(out), env=env, capture_output=True, text=True, timeout=120)
            self.assertEqual(signed_run.returncode, 0, signed_run.stdout + signed_run.stderr)
            signed = out / 'signed-windows-amd64'
            installer = signed / ('Scarlett-Node-%s-windows-amd64.exe' % VERSION)
            windows = lane.identities['windows']
            # What camp-accept-client.mjs leaves: the installed folder (its one stdout
            # line) and sign-windows-bundle.py's three acceptance files in --evidence.
            installed = folder / 'camp-a' / 't' / 'Scarlett Installed UI Acceptance'
            (installed / 'runtime').mkdir(parents=True)
            shutil.copyfile(str(signed / 'COMPONENTS.json'), str(installed / 'runtime' / 'COMPONENTS.json'))
            accept_client = write_tool(folder / 'guest', 'camp-accept-client.mjs', r"""
import { appendFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
const a = process.argv.slice(2);
appendFileSync(process.env.LANE_LOG, JSON.stringify({ accept: a }) + '\n');
if (process.env.FAKE_ACCEPT_EXIT) process.exit(Number(process.env.FAKE_ACCEPT_EXIT));
const evidence = a[a.indexOf('--evidence') + 1];
mkdirSync(evidence, { recursive: true });
for (const f of ['windows-installed-ui.json', 'windows-preferences-ui.json', 'windows-browser-import-ui.json']) {
  if (f !== process.env.FAKE_ACCEPT_SKIP) writeFileSync(join(evidence, f), '{}\n');
}
process.stdout.write(process.env.FAKE_INSTALLED + '\n');
""")
            stubs = folder / 'stubs'
            write_tool(stubs, 'powershell.exe', '#!/bin/sh\n'
                       'printf \'%s\\n\' "$*" >> "$SIGNATURE_CALLS"\n'
                       'while [ "$#" -gt 1 ]; do [ "$1" = -EvidenceFile ] && cp "$FAKE_SIGNATURES" "$2"; shift; done\n')
            built = {name: sha256((root / 'binaries' / (name + '-x86_64-pc-windows-msvc.exe')).read_bytes()) for name in lane.sidecars}
            built['scarlett-node-desktop'] = sha256((root / 'target' / 'release' / 'scarlett-node-desktop.exe').read_bytes())
            installer_sha = sha256(installer.read_bytes())

            def signatures(**changes):
                value = {'signature': 'self-signed-stable', 'publisherThumbprint': windows['sha1'].upper(),
                         'certificateSha256': windows['sha256'], 'trustResult': '0x800B0109',
                         'installer': {'sha256': installer_sha},
                         'installedExecutables': {n: {'sha256': h} for n, h in built.items()}}
                value.update(changes)
                path = folder / ('signatures-%s.json' % '-'.join(sorted(changes)) if changes else 'signatures.json')
                path.write_text(json.dumps(value))
                return path
            fixture = folder / 'scarlett-x-login-runtime-test.exe'
            fixture.write_bytes(fake_pe(b'fixture'))
            accept_env = dict(env, PATH='%s:%s' % (stubs, env['PATH']), FAKE_INSTALLED=str(installed),
                              FAKE_SIGNATURES=str(signatures()), SIGNATURE_CALLS=str(folder / 'signature-calls'))
            accept = [sys.executable, '-B', str(lane.driver), 'accept', str(lane.desktop), lane.node, str(accept_client),
                      str(out), VERSION, str(fixture), HEAD]
            evidence = signed / ('Scarlett-Node-%s-windows-amd64.evidence.json' % VERSION)

            # Each failure leaves no evidence, so nothing goes on to the updater signer.
            for extra, says in (({'FAKE_ACCEPT_EXIT': '1'}, 'Installed acceptance failed with exit code 1'),
                                ({'FAKE_ACCEPT_SKIP': 'windows-preferences-ui.json'}, 'left no windows-preferences-ui.json'),
                                ({'FAKE_INSTALLED': str(folder / 'nowhere')}, 'named no installed folder'),
                                ({'FAKE_SIGNATURES': str(signatures(installer={'sha256': '0' * 64}))}, 'Installer changed'),
                                ({'FAKE_SIGNATURES': str(signatures(trustResult='0x0'))}, 'differs from the selected pins')):
                with self.subTest(extra=sorted(extra)):
                    failed = subprocess.run(accept, env=dict(accept_env, **extra), capture_output=True, text=True, timeout=120)
                    self.assertEqual(failed.returncode, 1, failed.stdout + failed.stderr)
                    self.assertIn(says, failed.stderr)
                    self.assertFalse(evidence.exists())
            accept_env['FAKE_SIGNATURES'] = str(signatures())
            Path(accept_env['SIGNATURE_CALLS']).unlink()
            lane.log.unlink()

            result = subprocess.run(accept, env=accept_env, capture_output=True, text=True, timeout=120)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            calls = [json.loads(line) for line in lane.log.read_text().splitlines()]
            self.assertEqual(len(calls), 1)
            given = calls[0]['accept']
            self.assertEqual(given[:4], ['--installer', str(installer), '--x-login-fixture', str(fixture)])
            self.assertEqual(given[4], '--evidence')
            self.assertTrue(Path(given[5]).is_absolute())
            self.assertFalse(Path(given[5]).exists(), 'The acceptance folder is the run\'s own, and is gone after it')
            checked = Path(accept_env['SIGNATURE_CALLS']).read_text().split()
            # sec L4 on #153: as camp-accept-client.mjs runs check-windows-install.ps1, whatever the guest's policy.
            self.assertEqual(checked[:5], ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File'])
            self.assertEqual(checked[checked.index('-Installer') + 1], str(installer))
            self.assertEqual(checked[checked.index('-InstalledDirectory') + 1:checked.index('-ExpectedPublisherThumbprint')],
                             str(installed).split())
            self.assertEqual(sorted(os.listdir(signed)), sorted(['COMPONENTS.json', installer.name, evidence.name]))
            for name in os.listdir(signed):
                self.assertTrue(RELEASE_ARTIFACT.fullmatch('signed-windows-amd64/' + name), name)
            record = json.loads(evidence.read_text())
            manifest = load_module(SCRIPTS / 'release-manifest.py', 'release_manifest_for_test')
            manifest.check_evidence(record, 'windows-amd64', windows, installer_sha, installer.stat().st_size,
                                    sha256((signed / 'COMPONENTS.json').read_bytes()), HEAD)
            self.assertIs(record['installedFromThisInstaller'], True)
            self.assertIs(record['nativeInstalledLifecyclePreferencesAndBrowserAcceptance'], True)
            self.assertEqual(record['installerSha256'], installer_sha)

            again = subprocess.run(accept, env=accept_env, capture_output=True, text=True, timeout=120)
            self.assertEqual(again.returncode, 1, 'One acceptance per release')
            self.assertIn('Accept only the signed release', again.stderr)

    def test_camp_windows_lane_refuses_evidence_missing_either_field(self):
        with tempfile.TemporaryDirectory(prefix='scarlett-windows-lane-') as temp:
            driver = Path(temp) / 'camp_lane_driver.py'
            driver.write_text(here_string('laneDriver'))
            module = load_module(driver, 'camp_lane_driver_evidence')
        manifest = load_module(SCRIPTS / 'release-manifest.py', 'release_manifest_for_evidence')
        identity = json.loads((ROOT / 'desktop' / 'signing' / 'identities.json').read_text())['windows']
        installer, components = 'a' * 64, 'b' * 64
        good = {'schemaVersion': 1, 'sourceCommit': HEAD, 'signature': 'self-signed-stable',
                'publisherThumbprint': identity['sha1'].upper(), 'certificateSha1': identity['sha1'],
                'certificateSha256': identity['sha256'], 'installerSha256': installer,
                'componentManifestSha256': components, 'installedFromThisInstaller': True,
                'nativeInstalledLifecyclePreferencesAndBrowserAcceptance': True, 'vendorBytesPreserved': True,
                'providerJobs': 0, 'realAccountLoginAndUpgradeAcceptance': 'separate gates required',
                'trustResult': '0x800B0109'}
        module.check_release_evidence(manifest, good, identity, installer, 1, components, HEAD)
        for field in ('installedFromThisInstaller', 'nativeInstalledLifecyclePreferencesAndBrowserAcceptance'):
            for record in ({k: v for k, v in good.items() if k != field}, dict(good, **{field: False}),
                           dict(good, **{field: 'true'})):
                with self.subTest(field=field, value=record.get(field, 'missing')):
                    with self.assertRaises(module.LaneFailure):
                        module.check_release_evidence(manifest, record, identity, installer, 1, components, HEAD)
        with self.assertRaises(module.LaneFailure):
            module.check_release_evidence(manifest, good, identity, 'c' * 64, 1, components, HEAD)

    def test_windows_rust_wrapper_takes_only_the_pinned_channel(self):
        rustc = shutil.which('rustc')
        if not rustc:
            self.skipTest('rustc is required to build the wrapper')
        with tempfile.TemporaryDirectory(prefix='scarlett-rust-wrapper-') as temp:
            folder = Path(temp)
            source = folder / 'shim.rs'
            source.write_text(here_string('laneRustShim'))
            tool = write_tool(folder, 'tool', '#!/bin/sh\nprintf \'%s\\n\' "$*" > "$TOOL_ARGS"\nexit "${TOOL_EXIT:-0}"\n')
            shim = folder / 'cargo'
            env = dict(os.environ, CAMP_SHIM_TOOL=str(tool), CAMP_SHIM_CHANNEL=RUST_CHANNEL, TMPDIR=str(folder))
            build = [rustc, '--edition', '2021', '-o', str(shim), str(source)]
            attempts = [build]
            # The check's kits link through their own C toolchain (CC), not a system cc.
            if os.environ.get('CC'):
                attempts.append(build + ['-C', 'linker=' + os.environ['CC']])
            for attempt in attempts:
                if subprocess.run(attempt, env=env, capture_output=True, timeout=300).returncode == 0:
                    break
            else:
                self.skipTest('rustc cannot build a binary here')
            args = folder / 'args'

            def run(*arguments, **extra):
                return subprocess.run([str(shim), *arguments], env=dict(env, TOOL_ARGS=str(args), **extra),
                                      capture_output=True, text=True, timeout=30)
            self.assertEqual(run('+' + RUST_CHANNEL, 'build', '--release').returncode, 0)
            self.assertEqual(args.read_text(), 'build --release\n')
            self.assertEqual(run('-vV').returncode, 0)
            self.assertEqual(args.read_text(), '-vV\n')
            args.unlink()
            refused = run('+nightly', 'build')
            self.assertEqual(refused.returncode, 2)
            self.assertIn('only Rust %s is installed here, not +nightly' % RUST_CHANNEL, refused.stderr)
            self.assertFalse(args.exists())
            self.assertEqual(run('+' + RUST_CHANNEL, TOOL_EXIT='7').returncode, 7)

    def test_camp_windows_lane_exits_0_and_never_reaches_the_pfx_path(self):
        # sec B1 on #153: a lane run that succeeds stops there, exit 0, and never goes on to the
        # PFX path below it, which lane mode refuses. The pod has no PowerShell, so this reads the
        # block's own statements: the lines one level in, outside the here-strings.
        text, start, end = lane_block()
        self.assertTrue(text[end:].startswith('\n}\n\nif (-not $env:RELEASE_VERSION)'))
        top, exits, in_here = [], [], False
        for line in text[start:end].split('\n')[1:]:
            if in_here:
                in_here = not (line.startswith("'@") or line.startswith('"@'))
                continue
            self.assertFalse(line.startswith('}'), 'the lane block closes only at its end: ' + line)
            code = line.split('#', 1)[0] if line.lstrip().startswith('#') else line
            exits += re.findall(r'\bexit\s+(\S+)', code)
            if re.match(r'^    [^ #]', line):
                top.append(line.strip())
            in_here = bool(re.search(r"@['\"]\s*$", line))
        self.assertEqual(top[-3:], ['} finally {', '}', 'exit 0'], 'after the try/finally, the block ends the script with 0')
        self.assertFalse([t for t in top if t.startswith('} catch')], 'nothing in the block swallows a failed step')
        self.assertEqual(exits, ['2', '0'], 'the refusal (2) and the end of a run (0): no other way out of the block')
        # The finally holds no exit or return that would hide a failure, and a throw in the try
        # ends the script non-zero: 'Stop' is set before the block.
        tail = text[start:end][text[start:end].rindex('    } finally {'):]
        self.assertNotRegex(tail.split('\n    }\n')[0], r'\b(exit|return)\b')
        self.assertLess(text.index("$ErrorActionPreference = 'Stop'"), start)

    def test_camp_windows_lane_driver_refuses_a_truncated_pe_header(self):
        # sec L3 on #153: a header cut between the PE signature and the optional header's magic is
        # unsigned, never a struct.error.
        with tempfile.TemporaryDirectory(prefix='scarlett-windows-pe-') as temp:
            driver = Path(temp) / 'camp-lane-driver.py'
            driver.write_text(here_string('laneDriver'))
            module = load_module(driver, 'camp_lane_driver_pe')
            whole = fake_pe(b'x')
            pe = struct.unpack_from('<I', whole, 0x3c)[0]
            for cut in (pe + 24, pe + 25):
                with self.subTest(cut=cut):
                    path = Path(temp) / ('cut-%d.exe' % cut)
                    path.write_bytes(whole[:cut])
                    self.assertFalse(module.authenticode_signed(path))
            path = Path(temp) / 'whole.exe'
            path.write_bytes(whole)
            self.assertFalse(module.authenticode_signed(path), 'an empty certificate table is unsigned')

    def test_mac_and_linux_lanes_refuse_an_output_dir_that_is_a_link(self):
        # sec L5 on #153: a dangling link is not -e, but it is still a link.
        for name in ('mac', 'linux'):
            with self.subTest(lane=name), tempfile.TemporaryDirectory(prefix='scarlett %s link ' % name) as temp:
                folder = Path(temp)
                if name == 'mac':
                    script, env = mac_fixture(folder)
                else:
                    script = folder / 'tree' / 'desktop' / 'scripts' / 'camp-linux-release.sh'
                    script.parent.mkdir(parents=True)
                    shutil.copy2(CAMP_LINUX_RELEASE, script)
                    env = {'PATH': system_bin(folder), 'TMPDIR': str(folder), 'HOME': str(folder), 'RELEASE_VERSION': VERSION,
                           'NODE_COMMIT': 'cd' * 20, 'CALLS': str(folder / 'calls')}
                for target in (folder / 'nowhere', folder / 'elsewhere'):
                    with self.subTest(target=target.name):
                        link = folder / ('out-' + target.name)
                        if target.name == 'elsewhere':
                            target.mkdir()
                        link.symlink_to(target)
                        Path(env['CALLS']).unlink(missing_ok=True)
                        result = run_bash(script, dict(env, OUTPUT_DIR=str(link)))
                        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                        self.assertIn('OUTPUT_DIR must be a new or empty directory', result.stderr)
                        self.assertFalse(target.exists() and any(target.iterdir()))
                        self.assertEqual(call_lines(env['CALLS']), [], 'nothing ran')

    def test_camp_windows_lane_refusal_runs(self):
        shell = shutil.which('pwsh') or shutil.which('powershell.exe')
        if not shell:
            self.skipTest('PowerShell is required to run the Windows lane refusal')
        with tempfile.TemporaryDirectory(prefix='scarlett-windows-lane-') as temp:
            script = Path(temp) / 'desktop' / 'scripts' / 'camp-windows-release.ps1'
            script.parent.mkdir(parents=True)
            shutil.copy2(CAMP_WINDOWS, script)
            env = {k: v for k, v in os.environ.items() if k in ('PATH', 'SystemRoot', 'HOME', 'TMPDIR', 'TEMP', 'TMP')}
            env.update(CAMP_WIN_LANE='1', RELEASE_VERSION=VERSION, ARTIFACTS=temp,
                       SCARLETT_WINDOWS_PFX_PASSWORD=SYNTHETIC_SECRET, SCARLETT_WINDOWS_PFX_PATH=str(script))
            command = [shell, '-NoProfile', '-NonInteractive', '-File', str(script)]
            result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn('SCARLETT_WINDOWS_PFX_PASSWORD', result.stderr)
            self.assertNotIn(SYNTHETIC_SECRET, result.stdout + result.stderr)
            env = {k: v for k, v in env.items() if not k.startswith('SCARLETT_')}
            missing = subprocess.run(command, env=env, capture_output=True, text=True, timeout=60)
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn('CAMP_WIN_SIGN_CLIENT', missing.stdout + missing.stderr)


if __name__ == '__main__':
    unittest.main()
