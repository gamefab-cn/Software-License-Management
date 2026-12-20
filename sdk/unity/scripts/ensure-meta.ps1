param(
    # Only report missing .meta files (non-zero exit code if any are missing), do not create them.
    [switch]$Check,
    [string]$PackageRoot = ""
)

# Unity treats UPM packages installed from Git URL / tarball as immutable:
# EVERY file and folder inside the package must ship with a .meta file,
# otherwise Unity logs "has no meta file, but it's in an immutable folder" and ignores the asset.
# This script generates deterministic, stable GUIDs (MD5 of the package-relative path) for missing .meta files.

$ErrorActionPreference = "Stop"

if (-not $PackageRoot) {
    $PackageRoot = Join-Path (Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)) "com.licenguard.sdk"
}
$PackageRoot = (Resolve-Path $PackageRoot).Path.TrimEnd('\', '/')

function Get-StableGuid([string]$relPath) {
    $md5 = [System.Security.Cryptography.MD5]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes("com.licenguard.sdk/" + $relPath.Replace('\', '/'))
        return (($md5.ComputeHash($bytes) | ForEach-Object { $_.ToString("x2") }) -join "")
    }
    finally {
        $md5.Dispose()
    }
}

function Get-MetaContent([System.IO.FileSystemInfo]$item, [string]$guid) {
    if ($item.PSIsContainer) {
        return @"
fileFormatVersion: 2
guid: $guid
folderAsset: yes
DefaultImporter:
  externalObjects: {}
  userData: 
  assetBundleName: 
  assetBundleVariant: 
"@
    }

    switch ($item.Extension.ToLowerInvariant()) {
        ".cs" {
            return @"
fileFormatVersion: 2
guid: $guid
MonoImporter:
  externalObjects: {}
  serializedVersion: 2
  defaultReferences: []
  executionOrder: 0
  icon: {instanceID: 0}
  userData: 
  assetBundleName: 
  assetBundleVariant: 
"@
        }
        ".asmdef" {
            return @"
fileFormatVersion: 2
guid: $guid
AssemblyDefinitionImporter:
  externalObjects: {}
  userData: 
  assetBundleName: 
  assetBundleVariant: 
"@
        }
        ".json" {
            if ($item.Name -eq "package.json") {
                return @"
fileFormatVersion: 2
guid: $guid
PackageManifestImporter:
  externalObjects: {}
  userData: 
  assetBundleName: 
  assetBundleVariant: 
"@
            }
        }
        { $_ -in @(".dll", ".so") } {
            throw "Native plugin '$($item.FullName)' has no .meta. Plugin .meta files must be authored by hand with correct platform settings."
        }
    }

    return @"
fileFormatVersion: 2
guid: $guid
TextScriptImporter:
  externalObjects: {}
  userData: 
  assetBundleName: 
  assetBundleVariant: 
"@
}

$items = Get-ChildItem -Path $PackageRoot -Recurse -Force |
    Where-Object {
        $_.Extension -ne ".meta" -and
        # Folders/files ending with '~' or starting with '.' are ignored by Unity and must NOT get .meta
        ($_.FullName.Substring($PackageRoot.Length) -notmatch '([\\/]\.[^\\/]+|~)([\\/]|$)')
    }

$missing = @()
foreach ($item in $items) {
    $metaPath = $item.FullName + ".meta"
    if (Test-Path -LiteralPath $metaPath) {
        continue
    }
    $rel = $item.FullName.Substring($PackageRoot.Length + 1)
    $missing += $rel
    if (-not $Check) {
        $content = (Get-MetaContent $item (Get-StableGuid $rel)) -replace "`r`n", "`n"
        [System.IO.File]::WriteAllText($metaPath, $content + "`n", (New-Object System.Text.UTF8Encoding($false)))
        Write-Host "Created: $rel.meta"
    }
}

# Detect orphan .meta files (meta without matching asset)
$orphans = Get-ChildItem -Path $PackageRoot -Recurse -Force -Filter "*.meta" |
    Where-Object { -not (Test-Path -LiteralPath ($_.FullName.Substring(0, $_.FullName.Length - 5))) }
foreach ($o in $orphans) {
    Write-Warning "Orphan meta (no matching asset): $($o.FullName.Substring($PackageRoot.Length + 1))"
}

# Detect duplicate GUIDs
$guidMap = @{}
foreach ($m in Get-ChildItem -Path $PackageRoot -Recurse -Force -Filter "*.meta") {
    $line = Select-String -LiteralPath $m.FullName -Pattern '^guid:\s*([0-9a-fA-F]{32})' | Select-Object -First 1
    if ($line) {
        $g = $line.Matches[0].Groups[1].Value.ToLowerInvariant()
        if ($guidMap.ContainsKey($g)) {
            throw "Duplicate GUID $g in '$($m.FullName)' and '$($guidMap[$g])'"
        }
        $guidMap[$g] = $m.FullName
    }
}

if ($Check) {
    if ($missing.Count -gt 0 -or $orphans.Count -gt 0) {
        $missing | ForEach-Object { Write-Host "Missing: $_.meta" }
        Write-Error "Unity package meta check failed: $($missing.Count) missing, $($orphans.Count) orphan."
        exit 1
    }
    Write-Host "Unity package meta check passed ($($guidMap.Count) .meta files, all GUIDs unique)."
}
else {
    Write-Host "Done. Created $($missing.Count) .meta file(s); $($guidMap.Count) total .meta files, all GUIDs unique."
}
