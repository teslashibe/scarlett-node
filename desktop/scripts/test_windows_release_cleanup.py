"""Fault injection for the Windows release wrapper, without signing keys."""
from pathlib import Path
import shutil
import subprocess
import unittest


class WindowsReleaseCleanup(unittest.TestCase):
    def test_cleanup_ownership_on_success_and_failure(self):
        shell = shutil.which('pwsh') or shutil.which('powershell.exe')
        if not shell:
            self.skipTest('PowerShell required for the executable cleanup regression')
        script = Path(__file__).with_name('test-windows-release-cleanup.ps1')
        result = subprocess.run(
            [shell, '-NoProfile', '-NonInteractive', '-File', str(script)],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        for case in ('build-failure', 'existing-identity', 'import-failure',
                     'signing-failure', 'success'):
            self.assertIn('PASS ' + case, result.stdout)
