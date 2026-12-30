param(
  [Parameter(Mandatory = $true)]
  [string]$Version,
  [string]$InstalledExe = ""
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$distDir = Join-Path $repoRoot 'dist'
$dlDir = Join-Path $env:USERPROFILE 'Downloads'
$iconPath = Join-Path $repoRoot 'src-tauri\icons\icon.ico'

# Optional local override from .env (KURO_INSTALLED_EXE)
$envFile = Join-Path $repoRoot '.env'
if (-not $InstalledExe -and (Test-Path $envFile)) {
  foreach ($raw in (Get-Content $envFile -ErrorAction SilentlyContinue)) {
    $line = $raw.Trim()
    if ($line -match '^KURO_INSTALLED_EXE\s*=\s*(.+)$') {
      $InstalledExe = $Matches[1].Trim().Trim('"').Trim("'")
    }
  }
}
if (-not $InstalledExe -and $env:KURO_INSTALLED_EXE) {
  $InstalledExe = $env:KURO_INSTALLED_EXE
}

# 1. Stop running Kuro processes cleanly
Get-Process -Name 'Kuro*','kuro*' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 400

$latestExe = Join-Path $distDir "Kuro-$Version-x64.exe"
$latestMsi = Join-Path $distDir "Kuro-$Version-Setup.msi"
$latestSetupExe = Join-Path $distDir "Kuro-$Version-Setup.exe"
$stableExe = Join-Path $distDir 'Kuro.exe'

if (-not (Test-Path $latestExe)) { throw "Missing $latestExe" }
Copy-Item -Force $latestExe $stableExe

# 2. Delete all older Kuro-*.exe and Kuro-*.msi from dist/
#    (keep only Kuro.exe + current version x64.exe / Setup.exe / Setup.msi)
Get-ChildItem $distDir -File | Where-Object {
  ($_.Name -like 'Kuro-*.exe' -and $_.Name -ne "Kuro-$Version-x64.exe" -and $_.Name -ne "Kuro-$Version-Setup.exe") -or
  ($_.Name -like 'Kuro-*.msi' -and $_.Name -ne "Kuro-$Version-Setup.msi") -or
  ($_.Name -eq 'kuro-update.json')
} | Remove-Item -Force

# 3. Delete all older Kuro-*-Setup.exe / Kuro-*.msi from Downloads/ (keep only current version)
Get-ChildItem $dlDir -File -ErrorAction SilentlyContinue | Where-Object {
  ($_.Name -like 'Kuro-*-Setup.exe' -and $_.Name -ne "Kuro-$Version-Setup.exe") -or
  ($_.Name -like 'Kuro-*.msi' -and $_.Name -ne "Kuro-$Version-Setup.msi")
} | Remove-Item -Force

if (Test-Path $latestSetupExe) {
  $dlSetupExe = Join-Path $dlDir "Kuro-$Version-Setup.exe"
  Copy-Item -Force $latestSetupExe $dlSetupExe
  Write-Output "SYNCED_SETUP_EXE=$dlSetupExe"
}

if (Test-Path $latestMsi) {
  $dlMsi = Join-Path $dlDir "Kuro-$Version-Setup.msi"
  Copy-Item -Force $latestMsi $dlMsi
  Write-Output "SYNCED_SETUP_MSI=$dlMsi"
}

# 4. Re-pin Windows Taskbar Kuro.lnk to stable dist\Kuro.exe (always latest!)
$tbLnk = "$env:APPDATA\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar\Kuro.lnk"
if (Test-Path $tbLnk) {
  $sh = New-Object -ComObject WScript.Shell
  $sc = $sh.CreateShortcut($tbLnk)
  $sc.TargetPath = $stableExe
  $sc.WorkingDirectory = $distDir
  if (Test-Path $iconPath) { $sc.IconLocation = "$iconPath,0" }
  $sc.Description = "Kuro Browser v$Version"
  $sc.Save()
  Write-Output "UPDATED_TASKBAR_LNK=$($sc.TargetPath)"
}

# 5. Also sync installed Start Menu copy if configured & user-writable
if ($InstalledExe -and (Test-Path $InstalledExe)) {
  try {
    Copy-Item -Force $latestExe $InstalledExe
    Write-Output "SYNCED_INSTALLED_EXE=$InstalledExe"
  } catch {
    Write-Output "SKIP_INSTALLED_EXE=$($_.Exception.Message)"
  }
}

# 6. Refresh Windows Shell icon/shortcut cache cleanly
Add-Type -Namespace Win32 -Name ShellRefresh -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("shell32.dll")]
public static extern void SHChangeNotify(int wEventId, int uFlags, System.IntPtr dwItem1, System.IntPtr dwItem2);
'@ -ErrorAction SilentlyContinue
[Win32.ShellRefresh]::SHChangeNotify(0x08000000, 0x0000, [IntPtr]::Zero, [IntPtr]::Zero)

Write-Output "SYNC_LATEST_OK=$Version"
