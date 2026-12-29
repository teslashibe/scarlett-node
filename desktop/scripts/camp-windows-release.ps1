# Camp native Windows release builder and signer.
#
# Builds the reviewed complete native runtime, builds the unsigned Windows
# executable, imports the pinned self-signed-stable PKCS#12 identity
# without -Exportable via import-windows-identity.ps1, signs and validates the
# NSIS installer via sign-windows-bundle.py, and removes the imported key with
# -DeleteKey in a finally block.
#
# Required environment:
#   RELEASE_VERSION               Desktop version matching tauri.conf.json
#   SCARLETT_WINDOWS_PFX_PATH     Path to PKCS#12 file (or SCARLETT_WINDOWS_PFX_BASE64)
#   SCARLETT_WINDOWS_PFX_PASSWORD Password for the PKCS#12 identity (never printed)
#   OUTPUT_DIR                    Absolute directory to receive signed-windows-amd64\
#
# Lane mode (CAMP_WIN_LANE=1, k8s-control#4710): the desktop release lane runs
# this in a throwaway Windows guest (win-runner.mjs, k8s-control#4708), where no
# key, password or identity ever is: camp-win-sign signs on camp-ci-1, and the
# guest's camp-sign-client.mjs (CAMP_WIN_SIGN_CLIENT) sends it each file over
# the boot's virtio-serial channel. Lane mode refuses to start with a signing
# variable in its environment (SCARLETT_WINDOWS_PFX_* above among them), and
# imports nothing. It builds with --config src-tauri/tauri.complete.generated.json,
# signs the three sidecars and the app through the client, then packages NSIS
# with the client as Tauri's signCommand (CAMP_SIGN_ROOT and CAMP_SIGN_PRESERVED
# reach it unchanged), all with sign-windows-bundle.py's own checks.
# Then the signed installer's installed-UI acceptance: the guest's
# camp-accept-client.mjs (CAMP_WIN_ACCEPT_CLIENT) runs check-windows-install.ps1
# in the desktop session of the image's autologon user, since the release runs
# as SYSTEM in session 0 (em's ruling A, k8s-control#4708). The lane checks the
# installed folder it names with check-windows-signatures.ps1, and writes the
# evidence only from that run. release-manifest.py check_evidence accepts nothing
# less, and nothing else. It leaves OUTPUT_DIR (default: ARTIFACTS) holding
#   signed-windows-amd64\Scarlett-Node-<version>-windows-amd64.exe
#   signed-windows-amd64\Scarlett-Node-<version>-windows-amd64.evidence.json
#   signed-windows-amd64\COMPONENTS.json
# Any failure, the acceptance's included, fails the release before the updater
# signer signs the version: win-runner.mjs checks the acceptance's record again.
#
# Lane environment (win-runner.mjs sets all but OUTPUT_DIR's default):
#   RELEASE_VERSION        Desktop version matching tauri.conf.json
#   CAMP_WIN_SIGN_CLIENT   The guest's camp-sign-client.mjs
#   CAMP_SIGN_ROOT         This checkout's desktop\src-tauri (the client's signing root)
#   CAMP_SIGN_PRESERVED    The client's record of provider files kept unsigned
#   CAMP_WIN_ACCEPT_CLIENT The guest's camp-accept-client.mjs, which also reads
#                          CAMP_WIN_ACCEPTANCE and CAMP_WIN_ACCEPT_SOURCE
#   OUTPUT_DIR             Absolute, empty directory (default: ARTIFACTS)
#   CAMP_RELEASE_COMMIT    When set, the commit the checkout must be at
$ErrorActionPreference = 'Stop'

if ($env:CAMP_WIN_LANE -eq '1') {
    # Names only, never values.
    $laneSecrets = '(?i)SCARLETT_WINDOWS_PFX|SCARLETT_MAC_P12|TAURI_SIGNING|SCARLETT_UPDATER_MINISIGN|SCARLETT_SIGNING|SCARLETT_WINDOWS_PUBLISHER|SCARLETT_WINDOWS_CERT|APPLE_SIGNING|APPLE_ID|APPLE_PASSWORD|SCARLETT_NOTARY|SIGNTOOL|KEYCHAIN|PASSWORD'
    $leaked = @(Get-ChildItem Env: | Where-Object { $_.Name -match $laneSecrets } | ForEach-Object { $_.Name } | Sort-Object)
    if ($leaked.Count -gt 0) {
        [Console]::Error.WriteLine('Refusing to start: signing variables in the environment (' + ($leaked -join ' ') + '). camp-win-sign signs on the host; this guest holds no key.')
        exit 2
    }

    if (-not $env:RELEASE_VERSION) { throw 'RELEASE_VERSION is required' }
    if (-not $env:OUTPUT_DIR) { $env:OUTPUT_DIR = $env:ARTIFACTS }
    if (-not $env:OUTPUT_DIR -or -not [System.IO.Path]::IsPathRooted($env:OUTPUT_DIR)) { throw 'OUTPUT_DIR (or ARTIFACTS) must be an absolute path' }
    $client = $env:CAMP_WIN_SIGN_CLIENT
    if (-not $client -or -not [System.IO.Path]::IsPathRooted($client) -or -not (Test-Path -LiteralPath $client -PathType Leaf)) {
        throw 'CAMP_WIN_SIGN_CLIENT must name the guest signing client'
    }
    $acceptClient = $env:CAMP_WIN_ACCEPT_CLIENT
    if (-not $acceptClient -or -not [System.IO.Path]::IsPathRooted($acceptClient) -or -not (Test-Path -LiteralPath $acceptClient -PathType Leaf)) {
        throw 'CAMP_WIN_ACCEPT_CLIENT must name the guest acceptance client'
    }
    $Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
    $signRoot = [System.IO.Path]::GetFullPath((Join-Path $Root 'desktop\src-tauri')).TrimEnd('\')
    if (-not $env:CAMP_SIGN_ROOT -or -not [System.IO.Path]::IsPathRooted($env:CAMP_SIGN_ROOT) -or [System.IO.Path]::GetFullPath($env:CAMP_SIGN_ROOT).TrimEnd('\') -ne $signRoot) {
        throw 'CAMP_SIGN_ROOT must be this checkout''s desktop\src-tauri'
    }
    if (-not $env:CAMP_SIGN_PRESERVED -or -not [System.IO.Path]::IsPathRooted($env:CAMP_SIGN_PRESERVED)) {
        throw 'CAMP_SIGN_PRESERVED must be an absolute path'
    }

    # win-runner.mjs gives the release only its own variables: put back the ones
    # Windows tools expect of any process (Winsock needs SystemRoot, Go's cache
    # LocalAppData), where they are missing.
    $folders = [ordered]@{
        'SystemRoot' = 'Windows'; 'windir' = 'Windows'; 'ProgramFiles' = 'ProgramFiles'
        'ProgramFiles(x86)' = 'ProgramFilesX86'; 'ProgramData' = 'CommonApplicationData'
        'USERPROFILE' = 'UserProfile'; 'APPDATA' = 'ApplicationData'; 'LOCALAPPDATA' = 'LocalApplicationData'
    }
    foreach ($name in @($folders.Keys)) {
        if (-not [Environment]::GetEnvironmentVariable($name)) {
            $folder = [Environment]::GetFolderPath($folders[$name])
            if ($folder) { [Environment]::SetEnvironmentVariable($name, $folder) }
        }
    }
    if (-not $env:SystemDrive -and $env:SystemRoot) { $env:SystemDrive = $env:SystemRoot.Substring(0, 2) }
    if (-not $env:ComSpec -and $env:SystemRoot) { $env:ComSpec = Join-Path $env:SystemRoot 'System32\cmd.exe' }
    if (-not $env:PATHEXT) { $env:PATHEXT = '.COM;.EXE;.BAT;.CMD' }
    # check-windows-signatures.ps1 runs only where OS says Windows_NT.
    if (-not $env:OS -and [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) { $env:OS = 'Windows_NT' }
    # Tauri CLI 2.x parses CI as a boolean (true|false), not "1" (which win-runner.mjs sets).
    if ($env:CI -eq '1') { $env:CI = 'true' }

    # rustup's toolchain selector (build-complete-runtime.sh's `cargo +1.95`,
    # prepare-complete-bundle.mjs's `rustc +1.95`) for the one pinned channel the
    # guest's standalone Rust has. Node finds only .com and .exe files, so the
    # wrappers are executables, built here from this source.
    $laneRustShim = @'
use std::process::{exit, Command};

fn main() {
    let tool = env!("CAMP_SHIM_TOOL");
    let pinned = concat!("+", env!("CAMP_SHIM_CHANNEL"));
    let mut args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if let Some(first) = args.first().and_then(|a| a.to_str()).map(str::to_owned) {
        if first == pinned {
            args.remove(0);
        } else if first.starts_with('+') {
            eprintln!("only Rust {} is installed here, not {}", &pinned[1..], first);
            exit(2);
        }
    }
    match Command::new(tool).args(&args).status() {
        Ok(status) => exit(status.code().unwrap_or(1)),
        Err(error) => {
            eprintln!("{}: {}", tool, error);
            exit(1);
        }
    }
}
'@

    # Signing and packaging, then the installed acceptance and its evidence:
    # sign-windows-bundle.py's checks and order, with camp-win-sign through the
    # client as the signer and camp-accept-client.mjs running the UI acceptance
    # in the autologon user's desktop. Usage:
    #   python driver.py sign DESKTOP NODE SIGN_CLIENT OUTPUT_DIR VERSION
    #   python driver.py accept DESKTOP NODE ACCEPT_CLIENT OUTPUT_DIR VERSION X_LOGIN_FIXTURE COMMIT
    $laneDriver = @'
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

# makensis compresses the whole payload twice (the uninstaller, then the installer).
NSIS_SECONDS = 3600
SIGN_SECONDS = 600
# camp-accept-client.mjs's own limits: 15 minutes for the desktop session, 25 for the run.
ACCEPT_SECONDS = 45 * 60
SIGNATURES_SECONDS = 600
TAURI_CLI = 'tauri-cli 2.12.1'
# sign-windows-bundle.py's acceptance files: check-windows-install.ps1 writes each.
ACCEPTANCE_UI = ('windows-installed-ui.json', 'windows-preferences-ui.json', 'windows-browser-import-ui.json')


class LaneFailure(Exception):
    pass


def lane_name(installer, version):
    """Tauri's NSIS installer name, as the release names it (no spaces)."""
    if installer != 'Scarlett Node_%s_x64-setup.exe' % version:
        raise LaneFailure('Expected the installer Scarlett Node_%s_x64-setup.exe, not %s' % (version, installer))
    return release_installer(version)


def signing_config(node, client):
    return {'bundle': {'targets': ['nsis'], 'windows': {'signCommand': {'cmd': node, 'args': [client, '%1']}}}}


def authenticode_signed(path):
    """The PE's certificate table (data directory 4) is not empty."""
    with open(path, 'rb') as stream:
        head = stream.read(4096)
    if len(head) < 64 or head[:2] != b'MZ':
        return False
    pe = struct.unpack_from('<I', head, 0x3c)[0]
    if pe + 26 > len(head) or head[pe:pe + 4] != b'PE\0\0':
        return False
    optional = pe + 24
    magic = struct.unpack_from('<H', head, optional)[0]
    directories = optional + {0x10b: 96, 0x20b: 112}.get(magic, len(head))
    if directories + 5 * 8 > len(head):
        return False
    _, size = struct.unpack_from('<II', head, directories + 4 * 8)
    return size > 0


def load_script(path, name):
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_bundle_tools(scripts):
    return load_script(scripts / 'sign-windows-bundle.py', 'sign_windows_bundle')


def release_installer(version):
    return 'Scarlett-Node-%s-windows-amd64.exe' % version


def release_evidence(version):
    return 'Scarlett-Node-%s-windows-amd64.evidence.json' % version


def check_release_evidence(manifest, record, identity, installer_sha256, installer_bytes, components_sha256, commit):
    """The assembler's own check_evidence, before the lane says the installer passed."""
    try:
        manifest.check_evidence(record, 'windows-amd64', identity, installer_sha256, installer_bytes,
                                components_sha256, commit)
    except ValueError as error:
        raise LaneFailure('The Windows evidence would not pass release-manifest.py: %s' % error) from None
    for field in ('installedFromThisInstaller', 'nativeInstalledLifecyclePreferencesAndBrowserAcceptance'):
        if record.get(field) is not True:
            raise LaneFailure('The Windows evidence does not say %s: true' % field)
    if record.get('installerSha256') != installer_sha256:
        raise LaneFailure('The Windows evidence names another installer')


def step(operation, arguments, cwd, env, seconds):
    """One child, with its output in the lane's log."""
    print(operation, flush=True)
    try:
        code = subprocess.run(arguments, cwd=str(cwd), env=env, timeout=seconds).returncode
    except subprocess.TimeoutExpired:
        raise LaneFailure('%s timed out after %d seconds' % (operation, seconds)) from None
    if code:
        raise LaneFailure('%s failed with exit code %d' % (operation, code))


def sign(desktop, node, client, output, version):
    desktop, output = Path(desktop), Path(output)
    if not desktop.is_absolute() or not output.is_absolute() or not Path(client).is_absolute():
        raise LaneFailure('Supply absolute paths')
    if output.is_symlink() or (output.exists() and (not output.is_dir() or any(output.iterdir()))):
        raise LaneFailure('OUTPUT_DIR must be a new or empty directory')
    tools = load_bundle_tools(desktop / 'scripts')
    root = desktop / 'src-tauri'
    env = dict(os.environ)
    identities = tools.signing_identities.load({})
    scheme, publisher, certificate, _ = tools.release_identity(
        {'SCARLETT_SIGNING_SCHEME': 'self-signed-stable',
         'SCARLETT_WINDOWS_PUBLISHER_THUMBPRINT': identities['windows']['sha1']}, identities)
    metadata = tools.verify_inputs(root)
    print('Unsigned inputs match the component inventory', flush=True)
    tools.check_prepared_payload(desktop, root, env)
    print('Unsigned payload check passed', flush=True)
    cli = tools.regular(desktop / 'node_modules/@tauri-apps/cli/tauri.js')
    got = subprocess.run([node, str(cli), '--version'], cwd=str(desktop), env=env, capture_output=True, timeout=180)
    if got.returncode or got.stdout.decode('utf-8', 'replace').strip() != TAURI_CLI:
        raise LaneFailure('Use the pinned Tauri CLI (%s)' % TAURI_CLI)
    setup_dir = root / 'target/release/bundle/nsis'
    if setup_dir.exists() and any(setup_dir.iterdir()):
        raise LaneFailure('Preserve previous installers and prepare a fresh NSIS destination')
    for name in sorted(tools.SIDECARS) + ['scarlett-node-desktop']:
        file = tools.sidecar(root, name) if name in tools.SIDECARS else root / 'target/release/scarlett-node-desktop.exe'
        before = tools.digest(tools.regular(file))
        step('Signing ' + name + ' through camp-win-sign', [node, client, str(file)], desktop, env, SIGN_SECONDS)
        if tools.digest(tools.regular(file)) == before or not authenticode_signed(file):
            raise LaneFailure('camp-win-sign returned no new signature for ' + name)
    final = tools.finalize_metadata(root, metadata, tools.release_signing(scheme, publisher, certificate))
    manifest = root / 'runtime/COMPONENTS.json'
    temporary = manifest.with_name('COMPONENTS.signing.tmp')
    with temporary.open('x') as file:
        json.dump(final, file, indent=2)
        file.write('\n')
    temporary.replace(manifest)
    tools.check_prepared_payload(desktop, root, env)
    print('Signed payload check passed', flush=True)
    with tempfile.TemporaryDirectory(prefix='scarlett-windows-signing-') as folder:
        configuration = Path(folder) / 'signing.json'
        configuration.write_text(json.dumps(signing_config(node, client)))
        # --no-binary-patching keeps the app's signature (sign-windows-bundle.py).
        with tools.nsis_signing_environment(root, env) as packaging_env:
            step('NSIS packaging, signed through camp-win-sign',
                 [node, str(cli), 'bundle', '--ci', '--bundles', 'nsis', '--no-binary-patching',
                  '--config', str(root / 'tauri.complete.generated.json'), '--config', str(configuration)],
                 desktop, packaging_env, NSIS_SECONDS)
    installers = sorted(setup_dir.glob('*.exe'))
    if len(installers) != 1:
        raise LaneFailure('Expected exactly one NSIS installer')
    if not authenticode_signed(installers[0]):
        raise LaneFailure('The NSIS installer is not signed')
    name = lane_name(installers[0].name, version)
    signed = output / 'signed-windows-amd64'
    signed.mkdir(parents=True)
    shutil.copyfile(str(installers[0]), str(signed / name))
    shutil.copyfile(str(manifest), str(signed / 'COMPONENTS.json'))
    print('Signed installer: signed-windows-amd64/%s sha256 %s' % (name, tools.digest(signed / name)), flush=True)


def accept(desktop, node, client, output, version, fixture, commit):
    """The signed installer's installed acceptance, and the release evidence from it."""
    desktop, output = Path(desktop), Path(output)
    if not all(Path(p).is_absolute() for p in (desktop, output, client, fixture)):
        raise LaneFailure('Supply absolute paths')
    if not re.fullmatch('[0-9a-f]{40}', commit):
        raise LaneFailure('Name the release commit')
    tools = load_bundle_tools(desktop / 'scripts')
    manifest_tool = load_script(desktop / 'scripts' / 'release-manifest.py', 'release_manifest')
    root = desktop / 'src-tauri'
    env = dict(os.environ)
    identities = tools.signing_identities.load({})
    scheme, publisher, certificate, _ = tools.release_identity(
        {'SCARLETT_SIGNING_SCHEME': 'self-signed-stable',
         'SCARLETT_WINDOWS_PUBLISHER_THUMBPRINT': identities['windows']['sha1']}, identities)
    signed = output / 'signed-windows-amd64'
    installer = signed / release_installer(version)
    components = signed / 'COMPONENTS.json'
    evidence = signed / release_evidence(version)
    if signed.is_symlink() or not signed.is_dir() or sorted(os.listdir(signed)) != sorted([installer.name, components.name]):
        raise LaneFailure('Accept only the signed release: %s and COMPONENTS.json, nothing else' % installer.name)
    installer_hash = tools.digest(tools.regular(installer))
    components_hash = tools.digest(tools.regular(components))
    if not authenticode_signed(installer):
        raise LaneFailure('The NSIS installer is not signed')
    if components_hash != tools.digest(tools.regular(root / 'runtime/COMPONENTS.json')):
        raise LaneFailure('COMPONENTS.json differs from the signed build')
    with tempfile.TemporaryDirectory(prefix='scarlett-windows-acceptance-') as folder:
        acceptance = Path(folder) / 'scarlett-installed-evidence'
        signature_file = Path(folder) / 'scarlett-signed-release-signatures.json'
        print('Installed acceptance in the autologon desktop (camp-accept-client.mjs)', flush=True)
        try:
            got = subprocess.run([node, client, '--installer', str(installer), '--x-login-fixture', fixture,
                                  '--evidence', str(acceptance)], cwd=str(desktop), env=env, stdout=subprocess.PIPE,
                                 timeout=ACCEPT_SECONDS)
        except subprocess.TimeoutExpired:
            raise LaneFailure('Installed acceptance timed out after %d seconds' % ACCEPT_SECONDS) from None
        if got.returncode:
            raise LaneFailure('Installed acceptance failed with exit code %d (camp-accept-client.mjs)' % got.returncode)
        lines = got.stdout.decode('utf-8', 'replace').splitlines()
        installed = Path(lines[0]) if len(lines) == 1 else None
        if installed is None or not installed.is_absolute() or installed.is_symlink() or not installed.is_dir():
            raise LaneFailure('camp-accept-client.mjs named no installed folder')
        for name in ACCEPTANCE_UI:
            if acceptance.joinpath(name).is_symlink() or not acceptance.joinpath(name).is_file():
                raise LaneFailure('The installed acceptance left no %s' % name)
        powershell = shutil.which('powershell.exe')
        if not powershell:
            raise LaneFailure('Windows PowerShell is required for the signature acceptance')
        step('Signature acceptance',
             [powershell, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', str(desktop / 'scripts/check-windows-signatures.ps1'),
              '-Installer', str(installer), '-InstalledDirectory', str(installed), '-ExpectedPublisherThumbprint', publisher,
              '-Scheme', scheme, '-CertificateSha256', certificate, '-EvidenceFile', str(signature_file)],
             desktop, env, SIGNATURES_SECONDS)
        signatures = json.loads(tools.regular(signature_file).read_text())
        if signatures.get('signature') != scheme or signatures.get('publisherThumbprint') != publisher or \
                signatures.get('certificateSha256') != certificate or signatures.get('trustResult') != tools.UNTRUSTED_ROOT:
            raise LaneFailure('Native signature evidence differs from the selected pins')
        if tools.digest(installer) != installer_hash or (signatures.get('installer') or {}).get('sha256') != installer_hash:
            raise LaneFailure('Installer changed during installed acceptance')
        if tools.digest(tools.regular(installed / 'runtime/COMPONENTS.json')) != components_hash:
            raise LaneFailure('Installed component manifest differs from the signed build')
        executables = signatures.get('installedExecutables') or {}
        for name in sorted(tools.SIDECARS | {'scarlett-node-desktop'}):
            built = tools.sidecar(root, name) if name in tools.SIDECARS else root / 'target/release/scarlett-node-desktop.exe'
            if (executables.get(name) or {}).get('sha256') != tools.digest(built):
                raise LaneFailure('Installed signed executable differs from the signed build: ' + name)
    # sign-windows-bundle.py's record, from this run only.
    record = {'schemaVersion': 1, 'sourceCommit': commit, 'signature': scheme,
              'publisherThumbprint': publisher, 'certificateSha1': publisher.lower(), 'certificateSha256': certificate,
              'installerSha256': installer_hash,
              'componentManifestSha256': components_hash, 'installedFromThisInstaller': True,
              'nativeInstalledLifecyclePreferencesAndBrowserAcceptance': True,
              'vendorBytesPreserved': True, 'providerJobs': 0,
              'realAccountLoginAndUpgradeAcceptance': 'separate gates required', 'trustResult': tools.UNTRUSTED_ROOT}
    check_release_evidence(manifest_tool, record, identities['windows'], installer_hash, installer.stat().st_size,
                           components_hash, commit)
    with evidence.open('x') as file:
        json.dump(record, file, indent=2)
        file.write('\n')
    print('Installed acceptance passed: signed-windows-amd64/%s' % evidence.name, flush=True)


if __name__ == '__main__':
    usage = {'sign': (sign, 'DESKTOP NODE SIGN_CLIENT OUTPUT_DIR VERSION'),
             'accept': (accept, 'DESKTOP NODE ACCEPT_CLIENT OUTPUT_DIR VERSION X_LOGIN_FIXTURE COMMIT')}
    command = usage.get(sys.argv[1]) if len(sys.argv) > 1 else None
    if not command or len(sys.argv) - 2 != len(command[1].split()):
        raise SystemExit('usage: driver.py sign %s | accept %s' % (usage['sign'][1], usage['accept'][1]))
    try:
        command[0](*sys.argv[2:])
    except Exception as error:  # noqa: BLE001 - one line names the failed step
        print('Windows lane %s failed: %s: %s' % (sys.argv[1], type(error).__name__, error), file=sys.stderr)
        raise SystemExit(1) from None
'@

    # Native tools write progress to stderr (cargo, npm, git). Windows PowerShell
    # turns a redirected stderr into error records, which 'Stop' would make
    # fatal: each native step runs with 'Continue' and its exit code decides.
    function Invoke-LaneNative([string]$What, [scriptblock]$Step) {
        $ErrorActionPreference = 'Continue'
        # A step whose native command never ran (not found) fails: never a stale 0 from the step before.
        $global:LASTEXITCODE = 1
        & $Step
        if ($LASTEXITCODE -ne 0) { throw ($What + ' failed') }
    }

    Push-Location $Root
    $work = Join-Path ([System.IO.Path]::GetTempPath()) ('scarlett-camp-win-' + [System.Guid]::NewGuid().ToString('N'))
    try {
        $head = [string](Invoke-LaneNative 'Reading the checked-out commit' { git rev-parse --verify 'HEAD^{commit}' })
        if ($head -cnotmatch '^[0-9a-f]{40}$') { throw 'The checkout has no commit' }
        if ($env:CAMP_RELEASE_COMMIT -and $head -cne $env:CAMP_RELEASE_COMMIT) { throw 'The checkout is not the release commit' }
        Write-Output "Camp Windows lane build: $env:RELEASE_VERSION windows-amd64 at $head"

        Invoke-LaneNative 'Version check' { python desktop/scripts/release-manifest.py check-version $env:RELEASE_VERSION }
        New-Item -ItemType Directory -Path $work -Force | Out-Null

        $toolchainFile = Get-Content -Raw -LiteralPath (Join-Path $Root 'desktop\src-tauri\rust-toolchain.toml')
        if ($toolchainFile -cmatch '(?m)^channel = "([0-9]+\.[0-9]+)"\r?$') { $rustChannel = $Matches[1] }
        else { throw 'desktop/src-tauri/rust-toolchain.toml names no channel' }
        if (-not (Get-Command rustup.exe -CommandType Application -ErrorAction SilentlyContinue)) {
            $realRustc = (Get-Command rustc.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Path
            $realCargo = (Get-Command cargo.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Path
            $shims = Join-Path $work 'rust-shims'
            New-Item -ItemType Directory -Path $shims -Force | Out-Null
            $shimSource = Join-Path $work 'rust-shim.rs'
            [System.IO.File]::WriteAllText($shimSource, $laneRustShim)
            $env:CAMP_SHIM_CHANNEL = $rustChannel
            foreach ($shim in @(@('cargo', $realCargo), @('rustc', $realRustc))) {
                $env:CAMP_SHIM_TOOL = $shim[1]
                Invoke-LaneNative 'Building the Rust toolchain wrapper' { & $realRustc --edition 2021 -O -o (Join-Path $shims ($shim[0] + '.exe')) $shimSource }
            }
            Remove-Item -LiteralPath Env:CAMP_SHIM_TOOL, Env:CAMP_SHIM_CHANNEL
            $env:PATH = $shims + ';' + $env:PATH
            # cargo's own rustc calls skip the wrapper.
            $env:RUSTC = $realRustc
        }
        $toolchain = [string](Invoke-LaneNative 'rustc --version' { rustc "+$rustChannel" --version })
        if (-not $toolchain.StartsWith('rustc ' + $rustChannel + '.')) { throw 'Rust is not the pinned channel' }
        Write-Output "Toolchain: $toolchain"

        $runtimeOut = Join-Path $work 'scarlett-runtime'
        Invoke-LaneNative 'build-complete-runtime.sh' { bash desktop/scripts/build-complete-runtime.sh win32-x64 $runtimeOut }
        # check-windows-install.ps1's reviewed native X-login fixture, as the
        # release CI builds it (camp-accept-client.mjs hands it to the session).
        $xLoginFixture = Join-Path $work 'scarlett-x-login-runtime-test.exe'
        Invoke-LaneNative 'Building the x-login-runtime fixture' { go test -c -o $xLoginFixture ./internal/xloginruntime }
        Invoke-LaneNative 'npm ci' { npm --prefix desktop ci --ignore-scripts }
        Push-Location (Join-Path $Root 'desktop')
        try {
            Invoke-LaneNative 'Unsigned Windows build' { npm run tauri build -- --no-bundle --config src-tauri/tauri.complete.generated.json }
        } finally {
            Pop-Location
        }
        $status = (Invoke-LaneNative 'Reading the checkout status' { git status --porcelain --untracked-files=no }) -join "`n"
        if ($status -and $status.Trim()) { throw 'Sign only a clean checkout of the release commit' }

        $node = (Get-Command node.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Path
        $driver = Join-Path $work 'camp-lane-driver.py'
        [System.IO.File]::WriteAllText($driver, $laneDriver)
        Invoke-LaneNative 'Windows lane signing and packaging' { python $driver sign (Join-Path $Root 'desktop') $node $client $env:OUTPUT_DIR $env:RELEASE_VERSION }
        # The evidence check_evidence needs (installedFromThisInstaller and
        # nativeInstalledLifecyclePreferencesAndBrowserAcceptance) comes only from
        # this installer's acceptance in the autologon user's desktop.
        Invoke-LaneNative 'Windows installed acceptance' { python $driver accept (Join-Path $Root 'desktop') $node $acceptClient $env:OUTPUT_DIR $env:RELEASE_VERSION $xLoginFixture $head }
        Write-Output ('Camp Windows release ready in ' + (Join-Path $env:OUTPUT_DIR 'signed-windows-amd64'))
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
        Pop-Location
    }
    # The lane is done: never on into the PFX path below, which lane mode refuses (sec B1 on scarlett-node#153).
    exit 0
}

if (-not $env:RELEASE_VERSION) { throw 'RELEASE_VERSION is required' }
if (-not $env:SCARLETT_WINDOWS_PFX_PASSWORD) { throw 'SCARLETT_WINDOWS_PFX_PASSWORD is required' }
if (-not $env:SCARLETT_WINDOWS_PFX_PATH -and -not $env:SCARLETT_WINDOWS_PFX_BASE64) {
    throw 'Set SCARLETT_WINDOWS_PFX_PATH or SCARLETT_WINDOWS_PFX_BASE64'
}
if (-not $env:OUTPUT_DIR) { throw 'OUTPUT_DIR is required' }

$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Push-Location $Root
$work = Join-Path ([System.IO.Path]::GetTempPath()) ('scarlett-camp-win-' + [System.Guid]::NewGuid().ToString('N'))
$signingDir = Join-Path $work 'signing'
$certPath = ''
$identityImported = $false

try {
    python desktop/scripts/release-manifest.py check-version $env:RELEASE_VERSION
    if ($LASTEXITCODE -ne 0) { throw 'Version check failed' }

    $pin = [string](python desktop/scripts/signing_identities.py get windows.sha1)
    if ($LASTEXITCODE -ne 0 -or $pin -cnotmatch '^[0-9a-f]{40}$') {
        throw 'Pinned Windows thumbprint unavailable'
    }
    $certPath = 'Cert:\CurrentUser\My\' + $pin.ToUpperInvariant()

    New-Item -ItemType Directory -Path $work -Force | Out-Null
    $runtimeOut = Join-Path $work 'scarlett-runtime'
    & bash desktop/scripts/build-complete-runtime.sh win32-x64 $runtimeOut
    if ($LASTEXITCODE -ne 0) { throw 'build-complete-runtime.sh failed' }

    $xLoginFixture = Join-Path $work 'scarlett-x-login-runtime-test.exe'
    & go test -c -o $xLoginFixture ./internal/xloginruntime
    if ($LASTEXITCODE -ne 0) { throw 'Building x-login-runtime fixture failed' }
    $env:SCARLETT_X_LOGIN_RUNTIME_FIXTURE = $xLoginFixture

    & npm --prefix desktop ci --ignore-scripts
    if ($LASTEXITCODE -ne 0) { throw 'npm ci failed' }
    Push-Location (Join-Path $Root 'desktop')
    try {
        & npm run tauri build -- --no-bundle --config src-tauri/tauri.complete.generated.json
        if ($LASTEXITCODE -ne 0) { throw 'Unsigned Windows build failed' }
    } finally {
        Pop-Location
    }

    New-Item -ItemType Directory -Path $signingDir -Force | Out-Null
    $pfx = Join-Path $signingDir 'identity.pfx'
    if ($env:SCARLETT_WINDOWS_PFX_PATH) {
        Copy-Item -LiteralPath $env:SCARLETT_WINDOWS_PFX_PATH -Destination $pfx -Force
    } else {
        [System.IO.File]::WriteAllBytes($pfx, [Convert]::FromBase64String($env:SCARLETT_WINDOWS_PFX_BASE64))
        $env:SCARLETT_WINDOWS_PFX_BASE64 = $null
    }

    # Import via the shared importer (without -Exportable); it deletes $pfx.
    & desktop/scripts/import-windows-identity.ps1 -Pfx $pfx -Thumbprint $pin
    if ($LASTEXITCODE -ne 0) { throw 'The Windows signing identity was not imported' }
    # The importer refuses existing identities and cleans up its own failures.
    # Only a successful import transfers cleanup responsibility to this wrapper.
    $identityImported = $true

    . desktop/scripts/sign-windows-file.ps1
    $env:SCARLETT_WINDOWS_SIGNTOOL = Find-WindowsSdkSignTool
    $env:SCARLETT_WINDOWS_PUBLISHER_THUMBPRINT = $pin
    $env:SCARLETT_SIGNING_SCHEME = 'self-signed-stable'

    $signedDir = Join-Path $env:OUTPUT_DIR 'signed-windows-amd64'
    New-Item -ItemType Directory -Path $signedDir -Force | Out-Null
    $evidence = Join-Path $signedDir ('Scarlett-Node-' + $env:RELEASE_VERSION + '-windows-amd64.evidence.json')

    python desktop/scripts/sign-windows-bundle.py (Join-Path $Root 'desktop') $evidence
    if ($LASTEXITCODE -ne 0) { throw 'Windows release signing failed' }

    $installers = @(Get-ChildItem -LiteralPath (Join-Path $Root 'desktop\src-tauri\target\release\bundle\nsis') -Filter '*.exe')
    if ($installers.Count -ne 1) { throw 'Expected exactly one signed Windows installer' }
    Copy-Item -LiteralPath $installers[0].FullName -Destination $signedDir
    Copy-Item -LiteralPath (Join-Path $Root 'desktop\src-tauri\runtime\COMPONENTS.json') -Destination $signedDir

    Write-Output "Camp Windows release ready in $signedDir"
} finally {
    if ($identityImported -and (Test-Path -LiteralPath $certPath)) {
        Remove-Item -LiteralPath $certPath -DeleteKey
    }
    Remove-Item -LiteralPath $signingDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    if ($identityImported -and (Test-Path -LiteralPath $certPath)) {
        throw 'The signing identity is still installed'
    }
    Pop-Location
}
