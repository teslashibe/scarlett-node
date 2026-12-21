"""Static release-script contracts: zero GitHub Actions, secrets only at import, strict cleanup."""
import os
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / 'desktop' / 'scripts'
CAMP_MAC = SCRIPTS / 'camp-mac-release.sh'
CAMP_WINDOWS = SCRIPTS / 'camp-windows-release.ps1'
CAMP_LINUX = SCRIPTS / 'camp-linux-assemble.sh'


class ReleaseWorkflowTests(unittest.TestCase):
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
        self.assertIn("open-agent-api.git 'refs/tags/v0.1.32^{}'", text)
        self.assertIn('3a2559dbe65c85a051de40e2bbafc2639fb99e73', text)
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
