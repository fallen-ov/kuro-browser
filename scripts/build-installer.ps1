param(
  [Parameter(Mandatory = $true)]
  [string]$Version,
  [switch]$PackOnly
)

# Kuro Setup installer build pipeline (Windows PowerShell 5.1)
#   1. GZIP-packs dist\Kuro-$Version-x64.exe -> installer\payload\kuro.exe.gz (+ payload-meta.json)
#   2. cargo build --release of installer\ (Tauri v2) embedding the payload
#   3. Copies the installer binary -> dist\Kuro-$Version-Setup.exe
#   4. Rebuilds dist\SHA256SUMS.txt

$ErrorActionPreference = 'Stop'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

$repoRoot = Split-Path -Parent $PSScriptRoot
$distDir = Join-Path $repoRoot 'dist'
$installerDir = Join-Path $repoRoot 'installer'
$payloadDir = Join-Path $installerDir 'payload'
$manifest = Join-Path $installerDir 'Cargo.toml'
$buildRs = Join-Path $installerDir 'build.rs'

$srcExe = Join-Path $distDir "Kuro-$Version-x64.exe"
$setupExe = Join-Path $distDir "Kuro-$Version-Setup.exe"
$setupMsi = Join-Path $distDir "Kuro-$Version-Setup.msi"
$gzPath = Join-Path $payloadDir 'kuro.exe.gz'
$metaPath = Join-Path $payloadDir 'payload-meta.json'

function Get-Sha256Hex([string]$Path) {
  return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

# ---------------------------------------------------------------- 0. Preconditions
if (-not (Test-Path -LiteralPath $srcExe)) { throw "Missing $srcExe (build Kuro $Version first)" }

# ---------------------------------------------------------------- 1. Pack payload
New-Item -ItemType Directory -Force -Path $payloadDir | Out-Null
Add-Type -AssemblyName System.IO.Compression

$sw = [System.Diagnostics.Stopwatch]::StartNew()
$inStream = [System.IO.File]::OpenRead($srcExe)
try {
  $outStream = [System.IO.File]::Create($gzPath)
  try {
    $gz = New-Object System.IO.Compression.GZipStream($outStream, [System.IO.Compression.CompressionLevel]::Optimal)
    try {
      $inStream.CopyTo($gz, 1048576)
    } finally {
      $gz.Dispose()
    }
  } finally {
    $outStream.Dispose()
  }
} finally {
  $inStream.Dispose()
}
$sw.Stop()

$uncompressedSize = (Get-Item -LiteralPath $srcExe).Length
$compressedSize = (Get-Item -LiteralPath $gzPath).Length
$srcSha = Get-Sha256Hex $srcExe

$metaJson = '{"version":"' + $Version + '","uncompressedSize":' + $uncompressedSize + ',"sha256":"' + $srcSha + '"}'
[System.IO.File]::WriteAllText($metaPath, $metaJson, $utf8NoBom)

$ratio = [math]::Round(100.0 * $compressedSize / $uncompressedSize, 2)
Write-Output "PAYLOAD_GZ=$gzPath"
Write-Output "PAYLOAD_UNCOMPRESSED_BYTES=$uncompressedSize"
Write-Output "PAYLOAD_COMPRESSED_BYTES=$compressedSize"
Write-Output "PAYLOAD_RATIO_PERCENT=$ratio"
Write-Output "PAYLOAD_SHA256=$srcSha"
Write-Output "PAYLOAD_PACK_MS=$($sw.ElapsedMilliseconds)"
if ($PackOnly) { Write-Output "PACK_ONLY_OK=$Version"; return }
if (-not (Test-Path -LiteralPath $manifest)) { throw "Missing $manifest" }

# ---------------------------------------------------------------- 2. Toolchain env
$sdkBin = 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64'
$env:RUSTUP_HOME = 'D:\rust\rustup'
$env:CARGO_HOME = 'D:\rust\cargo'
$env:TEMP = 'D:\rust\tmp'
$env:TMP = 'D:\rust\tmp'
$env:RC = Join-Path $sdkBin 'rc.exe'
$env:PATH = "$sdkBin;D:\rust\cargo\bin;" + $env:PATH
New-Item -ItemType Directory -Force -Path 'D:\rust\tmp' | Out-Null

# ---------------------------------------------------------------- 3. Build installer
if (Test-Path -LiteralPath $buildRs) {
  (Get-Item -LiteralPath $buildRs).LastWriteTime = Get-Date
}

# Resolve binary name from installer\Cargo.toml ([[bin]] name > [package] name)
$cargoText = [System.IO.File]::ReadAllText($manifest)
$binName = $null
$binMatch = [regex]::Match($cargoText, '(?ms)^\[\[bin\]\][^\[]*?^\s*name\s*=\s*"([^"]+)"')
if ($binMatch.Success) {
  $binName = $binMatch.Groups[1].Value
} else {
  $pkgMatch = [regex]::Match($cargoText, '(?ms)^\[package\][^\[]*?^\s*name\s*=\s*"([^"]+)"')
  if ($pkgMatch.Success) { $binName = $pkgMatch.Groups[1].Value }
}
if (-not $binName) { $binName = 'kuro-setup' }
Write-Output "INSTALLER_BIN_NAME=$binName"

$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
& cargo build --release --manifest-path $manifest 2>&1 | ForEach-Object { Write-Output "$_" }
$cargoExit = $LASTEXITCODE
$ErrorActionPreference = $prevEap
if ($cargoExit -ne 0) { throw "cargo build --release failed (exit $cargoExit)" }

$builtExe = Join-Path $installerDir "target\release\$binName.exe"
if (-not (Test-Path -LiteralPath $builtExe)) { throw "Missing built installer binary $builtExe" }

# ---------------------------------------------------------------- 4. Publish to dist\
Copy-Item -Force -LiteralPath $builtExe -Destination $setupExe
$setupSize = (Get-Item -LiteralPath $setupExe).Length
$setupSha = Get-Sha256Hex $setupExe
Write-Output "SETUP_EXE=$setupExe"
Write-Output "SETUP_EXE_BYTES=$setupSize"
Write-Output "SETUP_EXE_SHA256=$setupSha"

# ---------------------------------------------------------------- 5. SHA256SUMS.txt
$lines = New-Object System.Collections.Generic.List[string]
foreach ($f in @($srcExe, $setupExe, $setupMsi)) {
  if (Test-Path -LiteralPath $f) {
    $lines.Add("$(Get-Sha256Hex $f)  $(Split-Path -Leaf $f)")
  } else {
    Write-Output "SHA256SUMS_SKIP_MISSING=$(Split-Path -Leaf $f)"
  }
}
$sumsPath = Join-Path $distDir 'SHA256SUMS.txt'
[System.IO.File]::WriteAllText($sumsPath, (($lines -join "`r`n") + "`r`n"), $utf8NoBom)
Write-Output "SHA256SUMS=$sumsPath"

Write-Output "BUILD_INSTALLER_OK=$Version"
