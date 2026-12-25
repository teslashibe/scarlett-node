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
$ErrorActionPreference = 'Stop'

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
