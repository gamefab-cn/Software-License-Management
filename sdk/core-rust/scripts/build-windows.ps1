param(
    [switch]$EmbeddedKeysOnly,
    [string]$EmbedKeysJson = "",
    [string]$EmbedAppSecret = "",
    [string]$EmbedHwmSalt = ""
)

$ErrorActionPreference = "Stop"

if (-not $env:RUSTUP_HOME -and (Test-Path "D:\.rustup")) {
    $env:RUSTUP_HOME = "D:\.rustup"
}
if (-not $env:CARGO_HOME -and (Test-Path "D:\.cargo")) {
    $env:CARGO_HOME = "D:\.cargo"
}
if (Test-Path "D:\.cargo\bin") {
    $env:PATH = "D:\.cargo\bin;$env:PATH"
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$crateDir = Resolve-Path (Join-Path $scriptDir "..")
$destDir = Resolve-Path (Join-Path $crateDir "..\unity\com.licenguard.sdk") | ForEach-Object { Join-Path $_ "Plugins\x86_64" }
New-Item -ItemType Directory -Force -Path $destDir | Out-Null

if ($EmbedKeysJson) { $env:LICENGUARD_EMBED_KEYS_JSON = $EmbedKeysJson }
if ($EmbedAppSecret) { $env:LICENGUARD_EMBED_APP_SECRET = $EmbedAppSecret }
if ($EmbedHwmSalt) { $env:LICENGUARD_EMBED_HWM_SALT = $EmbedHwmSalt }

Push-Location $crateDir
try {
    $cargoArgs = @("build", "--release", "--target", "x86_64-pc-windows-msvc", "--lib")
    if ($EmbeddedKeysOnly) {
        $cargoArgs += @("--features", "embedded-keys-only")
    }
    Write-Host "Running: cargo $($cargoArgs -join ' ')"
    & cargo @cargoArgs
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build (Windows) failed with exit code $LASTEXITCODE"
    }

    $srcDll = Join-Path $crateDir "target\x86_64-pc-windows-msvc\release\licenguard_core.dll"
    $dstDll = Join-Path $destDir "licenguard_core.dll"
    Copy-Item -Path $srcDll -Destination $dstDll -Force
    $sizeKB = [math]::Round((Get-Item $dstDll).Length / 1KB, 1)
    Write-Host "Copied Windows DLL -> $dstDll ($sizeKB KB)"
}
finally {
    Pop-Location
}
