# Exercise the real release wrapper with synthetic commands and a simulated
# certificate store. No certificate provider, private key, compiler or signer runs.
param([string]$ReleaseScript = (Join-Path $PSScriptRoot 'camp-windows-release.ps1'))
$ErrorActionPreference = 'Stop'
$pin = 'a' * 40
$fixture = Join-Path ([System.IO.Path]::GetTempPath()) ('scarlett-cleanup-test-' + [guid]::NewGuid().ToString('N'))
$scripts = Join-Path $fixture 'desktop/scripts'
New-Item -ItemType Directory -Path $scripts -Force | Out-Null
Copy-Item -LiteralPath $ReleaseScript -Destination (Join-Path $scripts 'camp-windows-release.ps1')
New-Item -ItemType Directory -Path (Join-Path $fixture 'desktop/src-tauri/target/release/bundle/nsis') -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $fixture 'desktop/src-tauri/runtime') -Force | Out-Null
Set-Content -LiteralPath (Join-Path $fixture 'desktop/src-tauri/target/release/bundle/nsis/test.exe') -Value 'synthetic installer'
Set-Content -LiteralPath (Join-Path $fixture 'desktop/src-tauri/runtime/COMPONENTS.json') -Value '{}'
Set-Content -LiteralPath (Join-Path $scripts 'import-windows-identity.ps1') -Value @'
param([string]$Pfx, [string]$Thumbprint)
$global:ImportCalls++
if ($global:CertificateInstalled -or $global:Scenario -eq 'import-failure') {
    $global:LASTEXITCODE = 1
    return
}
$global:CertificateInstalled = $true
$global:LASTEXITCODE = 0
'@
Set-Content -LiteralPath (Join-Path $scripts 'sign-windows-file.ps1') -Value @'
function Find-WindowsSdkSignTool { return 'synthetic-signtool' }
'@

function python {
    $global:LASTEXITCODE = 0
    if ($args[0] -eq 'desktop/scripts/signing_identities.py') { return ('a' * 40) }
    if ($args[0] -eq 'desktop/scripts/sign-windows-bundle.py' -and $global:Scenario -eq 'signing-failure') {
        $global:LASTEXITCODE = 1
    }
}
function bash {
    $global:LASTEXITCODE = if ($global:Scenario -eq 'build-failure') { 1 } else { 0 }
}
function go { $global:LASTEXITCODE = 0 }
function npm { $global:LASTEXITCODE = 0 }

function Test-Path {
    [CmdletBinding()]
    param([string]$LiteralPath)
    if ($LiteralPath.StartsWith('Cert:', [StringComparison]::OrdinalIgnoreCase)) {
        if ($LiteralPath -ine ('Cert:\CurrentUser\My\' + ('A' * 40))) { throw 'Unexpected certificate path' }
        return $global:CertificateInstalled
    }
    Microsoft.PowerShell.Management\Test-Path @PSBoundParameters
}
function Remove-Item {
    [CmdletBinding()]
    param([string]$LiteralPath, [switch]$DeleteKey, [switch]$Recurse, [switch]$Force)
    if ($LiteralPath.StartsWith('Cert:', [StringComparison]::OrdinalIgnoreCase)) {
        if (-not $DeleteKey -or $LiteralPath -ine ('Cert:\CurrentUser\My\' + ('A' * 40))) {
            throw 'Unexpected certificate removal'
        }
        $global:RemovalCalls++
        $global:CertificateInstalled = $false
        return
    }
    if ($DeleteKey) { throw 'DeleteKey must only target the simulated certificate store' }
    $PSBoundParameters.Remove('DeleteKey') | Out-Null
    Microsoft.PowerShell.Management\Remove-Item @PSBoundParameters
}

$names = @('RELEASE_VERSION', 'SCARLETT_WINDOWS_PFX_PATH', 'SCARLETT_WINDOWS_PFX_BASE64',
    'SCARLETT_WINDOWS_PFX_PASSWORD', 'OUTPUT_DIR', 'SCARLETT_X_LOGIN_RUNTIME_FIXTURE',
    'SCARLETT_WINDOWS_SIGNTOOL', 'SCARLETT_WINDOWS_PUBLISHER_THUMBPRINT', 'SCARLETT_SIGNING_SCHEME')
$saved = @{}
foreach ($name in $names) { $saved[$name] = [Environment]::GetEnvironmentVariable($name) }
$location = Get-Location
$failures = @()
try {
    $cases = @(
        @{ Name = 'build-failure'; Existing = $true; Remains = $true; Imports = 0; Removes = 0; Error = 'build-complete-runtime.sh failed' },
        @{ Name = 'existing-identity'; Existing = $true; Remains = $true; Imports = 1; Removes = 0; Error = 'The Windows signing identity was not imported' },
        @{ Name = 'import-failure'; Existing = $false; Remains = $false; Imports = 1; Removes = 0; Error = 'The Windows signing identity was not imported' },
        @{ Name = 'signing-failure'; Existing = $false; Remains = $false; Imports = 1; Removes = 1; Error = 'Windows release signing failed' },
        @{ Name = 'success'; Existing = $false; Remains = $false; Imports = 1; Removes = 1; Error = '' }
    )
    foreach ($case in $cases) {
        $global:Scenario = $case.Name
        $global:CertificateInstalled = $case.Existing
        $global:ImportCalls = 0
        $global:RemovalCalls = 0
        $env:RELEASE_VERSION = '0.0.0-test'
        $env:SCARLETT_WINDOWS_PFX_PASSWORD = 'synthetic-only'
        $env:SCARLETT_WINDOWS_PFX_PATH = $null
        $env:SCARLETT_WINDOWS_PFX_BASE64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('synthetic PFX'))
        $env:OUTPUT_DIR = Join-Path $fixture 'output'
        $errorText = ''
        try { & (Join-Path $scripts 'camp-windows-release.ps1') | Out-Null }
        catch { $errorText = $_.Exception.Message }
        if ($global:CertificateInstalled -ne $case.Remains -or $global:ImportCalls -ne $case.Imports -or
            $global:RemovalCalls -ne $case.Removes -or $errorText -cne $case.Error -or
            (Get-Location).Path -ne $location.Path) {
            $failures += "$($case.Name): installed=$global:CertificateInstalled imports=$global:ImportCalls removals=$global:RemovalCalls error=$errorText"
        } else { Write-Output "PASS $($case.Name)" }
    }
} finally {
    Set-Location $location
    foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
    Microsoft.PowerShell.Management\Remove-Item -LiteralPath $fixture -Recurse -Force
}
if ($failures.Count) { throw ($failures -join "`n") }
