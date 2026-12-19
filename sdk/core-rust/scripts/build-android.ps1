param(
    [switch]$EmbeddedKeysOnly,
    [string]$EmbedKeysJson = "",
    [string]$EmbedAppSecret = "",
    [string]$EmbedHwmSalt = "",
    [int]$ApiLevel = 24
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

$ndkRoot = $env:ANDROID_NDK_HOME
if (-not $ndkRoot) { $ndkRoot = $env:NDK_HOME }
if (-not $ndkRoot -and (Test-Path "D:\.android\android-ndk-r27c")) {
    $ndkRoot = "D:\.android\android-ndk-r27c"
}
if (-not $ndkRoot -or -not (Test-Path $ndkRoot)) {
    throw "Android NDK not found. Set ANDROID_NDK_HOME or extract NDK r27c to D:\.android\android-ndk-r27c."
}

$llvmBin = Join-Path $ndkRoot "toolchains\llvm\prebuilt\windows-x86_64\bin"
if (-not (Test-Path $llvmBin)) {
    throw "NDK LLVM bin directory not found at $llvmBin"
}

$env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = Join-Path $llvmBin "aarch64-linux-android$ApiLevel-clang.cmd"
$env:CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER = Join-Path $llvmBin "armv7a-linux-androideabi$ApiLevel-clang.cmd"
$env:AR_aarch64_linux_android = Join-Path $llvmBin "llvm-ar.exe"
$env:AR_armv7_linux_androideabi = Join-Path $llvmBin "llvm-ar.exe"
# Required for Google Play Android 15+ 16KB ELF page-size compatibility
$env:RUSTFLAGS = "-C link-arg=-Wl,-z,max-page-size=16384"

if ($EmbedKeysJson) { $env:LICENGUARD_EMBED_KEYS_JSON = $EmbedKeysJson }
if ($EmbedAppSecret) { $env:LICENGUARD_EMBED_APP_SECRET = $EmbedAppSecret }
if ($EmbedHwmSalt) { $env:LICENGUARD_EMBED_HWM_SALT = $EmbedHwmSalt }

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$crateDir = Resolve-Path (Join-Path $scriptDir "..")
$upmRoot = Resolve-Path (Join-Path $crateDir "..\unity\com.licenguard.sdk")

$targets = @(
    @{ RustTarget = "aarch64-linux-android"; Abi = "arm64-v8a" },
    @{ RustTarget = "armv7-linux-androideabi"; Abi = "armeabi-v7a" }
)

Push-Location $crateDir
try {
    foreach ($t in $targets) {
        $rt = $t.RustTarget
        $abi = $t.Abi
        $cargoArgs = @("build", "--release", "--target", $rt, "--lib")
        if ($EmbeddedKeysOnly) {
            $cargoArgs += @("--features", "embedded-keys-only")
        }
        Write-Host "Building Android $abi ($rt): cargo $($cargoArgs -join ' ')"
        & cargo @cargoArgs
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build ($rt) failed with exit code $LASTEXITCODE"
        }

        $srcSo = Join-Path $crateDir "target\$rt\release\liblicenguard_core.so"
        $dstDir = Join-Path $upmRoot "Plugins\Android\libs\$abi"
        New-Item -ItemType Directory -Force -Path $dstDir | Out-Null
        $dstSo = Join-Path $dstDir "liblicenguard_core.so"
        Copy-Item -Path $srcSo -Destination $dstSo -Force
        $sizeKB = [math]::Round((Get-Item $dstSo).Length / 1KB, 1)
        Write-Host "Copied Android .so -> $dstSo ($sizeKB KB)"
    }
}
finally {
    Pop-Location
}
