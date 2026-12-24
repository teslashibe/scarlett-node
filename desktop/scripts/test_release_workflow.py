"""Release-script contracts, including fail-closed assembly before signing."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / 'desktop' / 'scripts'
CAMP_MAC = SCRIPTS / 'camp-mac-release.sh'
CAMP_WINDOWS = SCRIPTS / 'camp-windows-release.ps1'
CAMP_LINUX = SCRIPTS / 'camp-linux-assemble.sh'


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
        self.assertTrue(CAMP_MAC.is_file())
        self.assertTrue(os.access(CAMP_MAC, os.X_OK), 'camp-mac-release.sh must be executable')
        text = CAMP_MAC.read_text(encoding='utf-8')
        self.assertIn('release-manifest.py check-version "$RELEASE_VERSION"', text)
        self.assertIn('desktop/scripts/build-complete-runtime.sh "$NATIVE_PLATFORM"', text)
        self.assertIn('npm run tauri build -- --bundles app --no-sign --config src-tauri/tauri.complete.generated.json', text)
        self.assertIn('desktop/scripts/import-macos-identity.sh', text)
        self.assertIn('SCARLETT_SIGNING_SCHEME=self-signed-stable', text)
        self.assertIn('desktop/scripts/sign-macos-bundle.py', text)
        self.assertIn('trap cleanup EXIT', text)
        self.assertIn('security delete-keychain "$KEYCHAIN"', text)
        self.assertIn('security list-keychains -d user', text)
        self.assertIn('desktop/scripts/smoke-macos-dmg.sh', text)
        self.assertIn('scripts/package.sh "$RELEASE_VERSION"', text)
        self.assertIn('scripts/test-install.sh', text)
        self.assertNotIn('SCARLETT_SIGNING_REHEARSAL', text)
        self.assertNotIn('SCARLETT_SIGNING_IDENTITIES', text)
        self.assertNotIn('npm pack', text)
        self.assertNotIn('prepare-complete-bundle.mjs', text)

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


if __name__ == '__main__':
    unittest.main()
