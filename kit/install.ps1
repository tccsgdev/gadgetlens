<#
.SYNOPSIS
  GadgetLens installer: sets up everything an AI assistant needs to identify, read and change phones,
  drones, dev boards, USB drives and firmware on this Windows PC. Safe to run again: it repairs and
  upgrades in place. Pass -Safe for a read-only, no-shell build.

.DESCRIPTION
  Usually started by double-clicking Setup.cmd. What it does:
    1. Copies the kit to %USERPROFILE%\GadgetLens (change with -InstallDir).
    2. Makes sure Python 3.13 is installed (from python.org, via winget).
    3. Builds private Python environments for the tools (nothing is installed system-wide).
    4. Downloads Google's Android platform-tools and checks its fingerprint.
    5. Optional: Java + Ghidra 12.2 + the GhidraMCP plugin for firmware analysis (~650 MB).
    6. Optional: Apple's "Apple Devices" app, which Windows needs to see an iPhone or iPad.
    7. Installs the device-inspect skill (Claude Code + ~\.agents\skills for other agents), writes
       mcp-servers.json for any MCP app, and registers the tools with Claude Code if it is installed.
    8. Runs the doctor to prove every piece works.
  Every download is checked against a published SHA-1/SHA-256 before it is used.
  Nothing here talks to a phone, drone or board.

.EXAMPLE
  .\install.ps1                         # interactive (asks about Ghidra and Apple Devices)
  .\install.ps1 -Yes -Ghidra yes        # no questions (what an AI agent uses when it runs setup for you)
  .\install.ps1 -Yes -InstallClaude     # no questions, and install Claude Code's CLI if it is missing
  .\install.ps1 -Doctor                 # only check the install
  .\install.ps1 -Uninstall              # remove GadgetLens (leaves Python/Java/Apple Devices)
#>
[CmdletBinding()]
param(
  [string] $InstallDir = (Join-Path $env:USERPROFILE 'GadgetLens'),
  [ValidateSet('ask', 'yes', 'no')] [string] $Ghidra = 'ask',
  [ValidateSet('ask', 'yes', 'no')] [string] $AppleDevices = 'ask',
  [switch] $Yes,
  [switch] $ReplaceExisting,
  [switch] $NoRegister,
  [switch] $InstallClaude,
  [switch] $Doctor,
  [switch] $Uninstall,
  [switch] $Safe,   # locked-down build: no adb raw shell, no flight-controller config writes (default is full access)
  [string] $ClaudeConfigDir   # testing only: register into this Claude config folder instead of the real one
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$Source = $PSScriptRoot
$InstallDir = [IO.Path]::GetFullPath($InstallDir)

# --- pinned downloads (update these together with CHANGELOG.md) -------------------------------
$Pins = @{
  PlatformTools = @{ Url = 'https://dl.google.com/android/repository/platform-tools_r37.0.3-win.zip'
                     Sha1 = '7fea85bc18d0480bc81d3603952d666f49496e5a'; Size = 8188601 }
  Ghidra        = @{ Url = 'https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip'
                     Sha256 = '2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67'; Folder = 'ghidra_12.2_PUBLIC'; Version = '12.2' }
  GhidraMcp     = @{ Url = 'https://github.com/LaurieWired/GhidraMCP/releases/download/2.0/GhidraMCP-release-2-0.zip'
                     Sha256 = 'ebf904fd6782e429e95a60a24fe0724b20c0acb2dedb304135a5281f6b5f2e72'
                     WheelSha256 = 'af9818966da24afbd0a66824081f0486001c64614091caec3fa0e39d07367e8e' }
}
$WingetIds = @{ Python = 'Python.Python.3.13'; Jdk = 'EclipseAdoptium.Temurin.25.JDK'; AppleDevices = '9NP83LWLPZ9K' }

# --- output and logging ---------------------------------------------------------------------
New-Item -ItemType Directory -Force (Join-Path $InstallDir 'logs') | Out-Null
$script:LogFile = Join-Path $InstallDir ("logs\install-{0}.log" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
function Write-Log([string] $Text) { Add-Content -LiteralPath $script:LogFile -Value $Text -Encoding UTF8 }
function Say([string] $Text, [string] $Color = 'Gray') { Write-Host $Text -ForegroundColor $Color; Write-Log $Text }
function Step([string] $Text) { Say ''; Say "== $Text" 'Cyan' }
function Ok([string] $Text) { Say "   OK  $Text" 'Green' }
function Warn([string] $Text) { Say "   !!  $Text" 'Yellow' }
function Fail([string] $Text) {
  Say ''; Say "SETUP STOPPED: $Text" 'Red'
  Say "Full log: $script:LogFile" 'Red'
  Say 'Fix that, then run Setup.cmd again - it picks up where it left off.' 'Red'
  exit 1
}

function Invoke-Native {
  # Run an exe, log everything it prints (stdout and stderr), return exit code + text.
  param([Parameter(Mandatory)] [string] $Exe, [string[]] $Arguments = @(), [switch] $Show)
  $ErrorActionPreference = 'Continue'   # native stderr must not become a terminating error
  Write-Log ("   > {0} {1}" -f $Exe, ($Arguments -join ' '))
  $lines = & $Exe @Arguments 2>&1 | ForEach-Object {
    $s = "$_"; Write-Log "     $s"; if ($Show) { Write-Host "     $s" -ForegroundColor DarkGray }; $s
  }
  [pscustomobject]@{ Code = $LASTEXITCODE; Output = (@($lines) -join "`n") }
}

function Ask([string] $Question, [bool] $Default = $true) {
  if ($Yes) { return $Default }
  $hint = if ($Default) { '[Y/n]' } else { '[y/N]' }
  while ($true) {
    try { $a = Read-Host "$Question $hint" }
    catch { Fail "this window can't ask questions. Run it as: install.ps1 -Yes -Ghidra yes|no -AppleDevices yes|no" }
    Write-Log "$Question $hint -> $a"
    if (-not $a) { return $Default }
    if ($a -match '^(y|yes)$') { return $true }
    if ($a -match '^(n|no)$') { return $false }
  }
}

function Resolve-Choice([string] $Value, [string] $Question, [bool] $Default) {
  if ($Value -eq 'yes') { return $true }
  if ($Value -eq 'no') { return $false }
  return (Ask $Question $Default)
}

# --- downloads ------------------------------------------------------------------------------
function Get-VerifiedDownload {
  param([string] $Url, [string] $Algorithm, [string] $Hash, [long] $Size = 0)
  $dir = Join-Path $InstallDir 'cache\downloads'
  New-Item -ItemType Directory -Force $dir | Out-Null
  $file = Join-Path $dir ([IO.Path]::GetFileName(([Uri]$Url).AbsolutePath))
  if ((Test-Path $file) -and ((Get-FileHash $file -Algorithm $Algorithm).Hash -eq $Hash.ToUpper())) {
    Ok "already downloaded and verified: $([IO.Path]::GetFileName($file))"; return $file
  }
  Say "   downloading $Url"
  $curl = Join-Path $env:SystemRoot 'System32\curl.exe'
  if (Test-Path $curl) {
    $r = Invoke-Native $curl @('-L', '--fail', '--retry', '3', '--retry-delay', '5', '-sS', '-o', $file, $Url)
    if ($r.Code -ne 0) { Fail "download failed ($Url): $($r.Output)" }
  } else {
    try { Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $file } catch { Fail "download failed ($Url): $_" }
  }
  $actual = (Get-FileHash $file -Algorithm $Algorithm).Hash
  if ($actual -ne $Hash.ToUpper()) {
    Remove-Item $file -Force
    Fail "the download from $Url does not match its published $Algorithm fingerprint (got $actual). It was deleted. Try again later; if it keeps happening, the file may have been tampered with."
  }
  if ($Size -gt 0 -and (Get-Item $file).Length -ne $Size) { Fail "the download from $Url has the wrong size." }
  Ok "downloaded and verified ($Algorithm matches): $([IO.Path]::GetFileName($file))"
  return $file
}

function Expand-Zip([string] $Zip, [string] $Dest) {
  New-Item -ItemType Directory -Force $Dest | Out-Null
  $tar = Join-Path $env:SystemRoot 'System32\tar.exe'
  if (Test-Path $tar) {
    $r = Invoke-Native $tar @('-xf', $Zip, '-C', $Dest)
    if ($r.Code -eq 0) { return }
    Warn "tar could not unpack $([IO.Path]::GetFileName($Zip)); falling back to Expand-Archive (slower)."
  }
  Expand-Archive -LiteralPath $Zip -DestinationPath $Dest -Force
}

# --- Python ---------------------------------------------------------------------------------
function Test-Python313([string] $Exe) {
  if (-not $Exe -or -not (Test-Path $Exe) -or $Exe -match '\\WindowsApps\\') { return $false }
  $r = Invoke-Native $Exe @('-c', 'import sys; print(sys.version_info[:2] == (3, 13) and sys.maxsize > 2**32)')
  return ($r.Code -eq 0 -and $r.Output.Trim().EndsWith('True'))
}

function Find-Python313 {
  $candidates = @()
  $py = Get-Command py.exe -ErrorAction SilentlyContinue
  if ($py) {
    $r = Invoke-Native $py.Source @('-3.13', '-c', 'import sys; print(sys.executable)')
    if ($r.Code -eq 0) { $candidates += ($r.Output.Trim() -split "`n")[-1].Trim() }
  }
  foreach ($cmd in @(Get-Command python3.13.exe, python.exe -All -ErrorAction SilentlyContinue)) { $candidates += $cmd.Source }
  $candidates += @("$env:ProgramFiles\Python313\python.exe", "$env:LOCALAPPDATA\Programs\Python\Python313\python.exe",
                   'C:\Python313\python.exe')
  foreach ($c in $candidates) { if (Test-Python313 $c) { return $c } }
  return $null
}

function Install-WithWinget([string] $Id, [string] $What, [string[]] $Extra = @()) {
  $winget = Get-Command winget.exe -ErrorAction SilentlyContinue
  if (-not $winget) { return $false }
  Say "   installing $What with winget (Windows may ask for permission - click Yes)..."
  $wargs = @('install', '--id', $Id, '--exact', '--silent', '--accept-package-agreements',
             '--accept-source-agreements', '--disable-interactivity') + $Extra
  $r = Invoke-Native $winget.Source $wargs -Show
  # 0 = installed; -1978335189 (0x8A15002B) = already installed / no newer version
  return ($r.Code -eq 0 -or $r.Code -eq -1978335189)
}

# --- Python environments --------------------------------------------------------------------
function Build-Venv {
  param([string] $Name, [string[]] $Requirements, [scriptblock] $After, [string] $ExtraStamp = '')
  $dir = Join-Path $InstallDir "venv\$Name"
  $vpy = Join-Path $dir 'Scripts\python.exe'
  $stampFile = Join-Path $dir '.gadgetlens-stamp'
  $stamp = (($Requirements | ForEach-Object { (Get-FileHash $_ -Algorithm SHA256).Hash }) -join ',') + "|$ExtraStamp|$script:Python"
  if ((Test-Path $vpy) -and (Test-Path $stampFile) -and ((Get-Content $stampFile -Raw).Trim() -eq $stamp)) {
    Ok "$Name environment is up to date"; return
  }
  Say "   building the $Name environment (a few minutes the first time)..."
  $r = Invoke-Native $script:Python @('-m', 'venv', '--clear', $dir)
  if ($r.Code -ne 0) {
    Fail "could not create the $Name Python environment. If Claude is open, quit it completely (it keeps the tools running, which locks their files) and run Setup.cmd again. Details: $($r.Output)"
  }
  $env:PIP_CACHE_DIR = Join-Path $InstallDir 'cache\pip'
  foreach ($req in $Requirements) {
    $r = Invoke-Native $vpy @('-m', 'pip', 'install', '--disable-pip-version-check', '--no-input',
                              '--progress-bar', 'off', '-r', $req)
    if ($r.Code -ne 0) {
      $tail = ($r.Output -split "`n" | Select-Object -Last 8) -join "`n"
      Fail "installing Python packages for $Name failed. Check the internet connection. Last lines:`n$tail"
    }
  }
  if ($After) { & $After $vpy }
  Set-Content -LiteralPath $stampFile -Value $stamp -Encoding ASCII
  Ok "$Name environment built"
}

# --- Java / Ghidra --------------------------------------------------------------------------
function Find-Jdk {
  $c = @()
  foreach ($scope in 'Machine', 'User') { $h = [Environment]::GetEnvironmentVariable('JAVA_HOME', $scope); if ($h) { $c += $h } }
  foreach ($root in "$env:ProgramFiles\Eclipse Adoptium", "$env:ProgramFiles\Microsoft", "$env:ProgramFiles\Java") {
    $c += @(Get-ChildItem $root -Directory -Filter 'jdk-*' -ErrorAction SilentlyContinue | Sort-Object Name -Descending | ForEach-Object FullName)
  }
  foreach ($j in $c) {
    $java = Join-Path $j 'bin\java.exe'
    if (-not (Test-Path $java)) { continue }
    $r = Invoke-Native $java @('-XshowSettings:properties', '-version')
    if ($r.Output -match 'java\.specification\.version = (\d+)' -and [int]$Matches[1] -ge 21) { return $j.TrimEnd('\') }
  }
  return $null
}

function Install-Ghidra {
  $jdk = Find-Jdk
  if (-not $jdk) {
    if (-not (Install-WithWinget $WingetIds.Jdk 'Java (Eclipse Temurin 25 JDK)' @('--scope', 'machine'))) {
      Fail 'Java could not be installed automatically. Install "Eclipse Temurin JDK 25" from https://adoptium.net, then run Setup.cmd again (or run it and answer No to Ghidra).'
    }
    $jdk = Find-Jdk
    if (-not $jdk) { Fail 'Java was installed but cannot be found yet. Restart the PC and run Setup.cmd again.' }
  }
  Ok "Java: $jdk"

  $gdir = Join-Path $InstallDir "ghidra\$($Pins.Ghidra.Folder)"
  if (-not (Test-Path (Join-Path $gdir 'ghidraRun.bat'))) {
    Say '   Ghidra is a ~570 MB download; this is the slow part.'
    $zip = Get-VerifiedDownload $Pins.Ghidra.Url 'SHA256' $Pins.Ghidra.Sha256
    Say '   unpacking Ghidra (a few minutes)...'
    Expand-Zip $zip (Join-Path $InstallDir 'ghidra')
    if (-not (Test-Path (Join-Path $gdir 'ghidraRun.bat'))) { Fail "Ghidra did not unpack where expected ($gdir)." }
  }
  Ok "Ghidra $($Pins.Ghidra.Version): $gdir"

  # Memory: half the RAM, between 2 and 8 GB. Settings/cache inside the kit (not AppData): programs a
  # Microsoft Store app launches get their AppData writes redirected, which breaks Ghidra's scripts.
  $ramGb = [math]::Floor((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)
  $mem = '{0}G' -f [math]::Max(2, [math]::Min(8, [math]::Floor($ramGb / 2)))
  foreach ($bat in (Join-Path $gdir 'ghidraRun.bat'), (Join-Path $gdir 'support\analyzeHeadless.bat')) {
    $t = [IO.File]::ReadAllText($bat)
    [IO.File]::WriteAllText($bat, ($t -replace '(?m)^set MAXMEM_DEFAULT=.*$', "set MAXMEM_DEFAULT=$mem"))
  }
  $lp = Join-Path $gdir 'support\launch.properties'
  $fwd = { param($p) $p -replace '\\', '/' }
  # (No inline comments: in a .properties file "# ..." after a value becomes part of the value.)
  $lines = [IO.File]::ReadAllLines($lp) | Where-Object {
    $_ -notmatch '^VMARGS=-Dapplication\.(settingsdir|cachedir)=' -and $_ -ne '# GadgetLens: keep Ghidra settings and cache in the GadgetLens folder'
  }
  $lines = $lines | ForEach-Object { if ($_ -match '^JAVA_HOME_OVERRIDE=') { "JAVA_HOME_OVERRIDE=$jdk" } else { $_ } }
  $lines += '# GadgetLens: keep Ghidra settings and cache in the GadgetLens folder'
  $lines += "VMARGS=-Dapplication.settingsdir=$(& $fwd (Join-Path $InstallDir 'ghidra\user-settings'))"
  $lines += "VMARGS=-Dapplication.cachedir=$(& $fwd (Join-Path $InstallDir 'ghidra\user-cache'))"
  [IO.File]::WriteAllLines($lp, [string[]]$lines)
  Ok "Ghidra configured (memory $mem, settings kept in the GadgetLens folder)"

  # GhidraMCP: official 2.0 release; its plugin targets Ghidra 12.1.4, so its version line is set to ours.
  $mcpZip = Get-VerifiedDownload $Pins.GhidraMcp.Url 'SHA256' $Pins.GhidraMcp.Sha256
  $x = Join-Path $InstallDir 'cache\ghidramcp'
  if (Test-Path $x) { Remove-Item $x -Recurse -Force }
  Expand-Zip $mcpZip $x
  $wheel = Get-ChildItem $x -Recurse -Filter 'ghidra_mcp-*.whl' | Select-Object -First 1
  if (-not $wheel -or (Get-FileHash $wheel.FullName -Algorithm SHA256).Hash -ne $Pins.GhidraMcp.WheelSha256.ToUpper()) {
    Fail 'the GhidraMCP bridge inside the release does not match its pinned fingerprint.'
  }
  $script:GhidraWheel = $wheel.FullName
  $pluginZip = $null
  foreach ($z in Get-ChildItem $x -Recurse -Filter '*.zip') {
    $za = [IO.Compression.ZipFile]::OpenRead($z.FullName)
    try { if ($za.Entries | Where-Object FullName -match 'extension\.properties$') { $pluginZip = $z } } finally { $za.Dispose() }
    if ($pluginZip) { break }
  }
  if (-not $pluginZip) { Fail 'could not find the GhidraMCP plugin inside its release zip.' }
  $ext = Join-Path $gdir 'Ghidra\Extensions'
  if (Test-Path (Join-Path $ext 'GhidraMCP')) { Remove-Item (Join-Path $ext 'GhidraMCP') -Recurse -Force }
  Expand-Zip $pluginZip.FullName $ext
  $props = Get-ChildItem (Join-Path $ext 'GhidraMCP') -Recurse -Filter 'extension.properties' | Select-Object -First 1
  $t = [IO.File]::ReadAllText($props.FullName)
  [IO.File]::WriteAllText($props.FullName, ($t -replace '(?m)^version=.*$', "version=$($Pins.Ghidra.Version)"))
  Ok "GhidraMCP plugin installed (set to Ghidra $($Pins.Ghidra.Version))"
  # One place that names the JDK for the headless helper and the doctor (no system env vars changed).
  Set-Content -LiteralPath (Join-Path $InstallDir 'ghidra\java-home.txt') -Value $jdk -Encoding UTF8
}

# --- Apple Devices --------------------------------------------------------------------------
function Test-AppleDriver {
  return [bool]((Get-AppxPackage -Name '*AppleDevices*' -ErrorAction SilentlyContinue) -or
                (Get-AppxPackage -Name '*AppleInc.iTunes*' -ErrorAction SilentlyContinue) -or
                (Get-Service -Name 'Apple Mobile Device Service' -ErrorAction SilentlyContinue))
}

# ============================================================================================
Add-Type -AssemblyName System.IO.Compression.FileSystem
Say "GadgetLens installer  (version $(Get-Content (Join-Path $Source 'VERSION') -ErrorAction SilentlyContinue))" 'White'
Say "install folder: $InstallDir"
Say "log: $script:LogFile"
if ($ClaudeConfigDir) { $env:CLAUDE_CONFIG_DIR = [IO.Path]::GetFullPath($ClaudeConfigDir); Warn "TEST MODE: Claude config = $env:CLAUDE_CONFIG_DIR" }

if (-not [Environment]::Is64BitOperatingSystem) { Fail 'GadgetLens needs 64-bit Windows 10 or 11.' }
if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { Warn 'This PC has an ARM processor. Some parts may not install; x64 PCs are what GadgetLens is tested on.' }

$corePy = Join-Path $InstallDir 'venv\core\Scripts\python.exe'

if ($Doctor) {
  if (-not (Test-Path $corePy)) { Fail 'GadgetLens is not installed yet. Run Setup.cmd first.' }
  & $corePy -I (Join-Path $InstallDir 'tools\doctor.py'); exit $LASTEXITCODE
}

if ($Uninstall) {
  Step 'Removing GadgetLens'
  Say 'Quit Claude completely first (it keeps the tools running, which locks their files).'
  # -Uninstall -Yes means "yes, remove it" (Ask's -Yes default would otherwise be No here)
  if (-not ($Yes -or (Ask "Remove GadgetLens from Claude and delete $InstallDir ?" $false))) { Say 'Nothing removed.'; exit 0 }
  if (Test-Path $corePy) {
    & $corePy -I (Join-Path $InstallDir 'tools\register.py') --kit $InstallDir --unregister
    if ($LASTEXITCODE -eq 4) {
      Say "Inside Claude: run the remove commands above first (or from Setup.cmd outside Claude), then -Uninstall again." 'Yellow'
      exit 4
    }
  }
  Set-Location $env:USERPROFILE
  Get-ChildItem $InstallDir -Force | Where-Object Name -ne 'logs' | Remove-Item -Recurse -Force
  Say "Removed. Left in place (uninstall from Settings > Apps if you want): Python 3.13, Java, Apple Devices. Log folder: $InstallDir\logs" 'Green'
  exit 0
}

# --- 0. what is going to happen -------------------------------------------------------------
Say ''
Say 'This sets up GadgetLens so your AI assistant can identify, read and change things you plug into this PC:'
Say '  phones (Android, iPhone), Bluetooth and Wi-Fi devices, drones, dev boards, USB drives, firmware,'
Say '  and check a phone for known spyware. (Pass -Safe for a read-only, no-shell build.)'
Say 'It installs Python 3.13 if needed, builds private tool environments in the folder above,'
Say "downloads Google's Android tools, installs the device-inspect skill, and connects the tools to Claude Code"
Say 'if it is installed (other AI apps get a ready-made mcp-servers.json).'
Say "Google's Android platform-tools are downloaded from Google and come under Google's own licence"
Say '(developer.android.com/studio/releases/platform-tools); installing them means you accept it.'
Say 'Downloads are checked against their published fingerprints. Takes about 5-25 minutes.'
if (-not (Ask 'Continue?' $true)) { Say 'Cancelled. Nothing was changed.'; exit 0 }
$wantGhidra = Resolve-Choice $Ghidra 'Also install Ghidra for firmware analysis? (~650 MB, adds Java)' $true
$wantApple = $false
if (-not (Test-AppleDriver)) {
  $wantApple = Resolve-Choice $AppleDevices "Install Apple's 'Apple Devices' app so iPhones/iPads can be read? (from the Microsoft Store)" $true
}

# --- 1. copy the kit ------------------------------------------------------------------------
Step '1/7  Copying GadgetLens files'
if (-not (Test-Path (Join-Path $Source 'servers\usb_inspector.py'))) {
  Fail 'the kit files are missing next to install.ps1. Extract the WHOLE zip first (right-click > Extract All), then run Setup.cmd from the extracted folder.'
}
$sameFolder = ([IO.Path]::GetFullPath($Source).TrimEnd('\') -ieq $InstallDir.TrimEnd('\'))
if (-not $sameFolder) {
  foreach ($item in 'servers', 'tools', 'tests', 'requirements', 'data', 'skill', 'vendor') {
    $dest = Join-Path $InstallDir $item
    if (Test-Path $dest) { Remove-Item $dest -Recurse -Force }   # kit-owned folders: replace wholesale on upgrade
    Copy-Item (Join-Path $Source $item) $dest -Recurse -Force
  }
  foreach ($f in 'install.ps1', 'Setup.cmd', 'VERSION', 'LICENSE', 'AGENTS.md', 'CLAUDE.md', 'START-HERE.txt', 'THIRD-PARTY-NOTICES.md') {
    if (Test-Path (Join-Path $Source $f)) { Copy-Item (Join-Path $Source $f) (Join-Path $InstallDir $f) -Force }
  }
}
# Files from a downloaded zip carry Windows' "came from the internet" mark; clear it on the kit's own files.
foreach ($item in 'servers', 'tools', 'tests', 'skill', 'vendor', 'install.ps1', 'Setup.cmd') {
  Get-ChildItem (Join-Path $InstallDir $item) -Recurse -File -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue
}
New-Item -ItemType Directory -Force (Join-Path $InstallDir 'reports') | Out-Null
Ok "files in $InstallDir"
# Capability level: full read-write by default; -Safe drops a marker kitconfig reads to lock it down.
$marker = Join-Path $InstallDir 'SAFE-MODE'
if ($Safe) {
  Set-Content -Path $marker -Value 'Locked-down build: adb raw shell off, flight-controller config writes off.' -Encoding utf8
  Ok 'safe mode: adb shell and flight-controller writes are OFF'
} elseif (Test-Path $marker) {
  Remove-Item $marker -Force   # a normal run restores full read-write access
  Ok 'full access: adb shell and flight-controller writes are ON'
}

# --- 2. Python ------------------------------------------------------------------------------
Step '2/7  Python 3.13'
$script:Python = Find-Python313
if (-not $script:Python) {
  if (-not (Install-WithWinget $WingetIds.Python 'Python 3.13 (python.org)' @('--scope', 'machine'))) {
    Fail 'Python 3.13 could not be installed automatically. Install it from https://www.python.org/downloads/windows/ (64-bit), then run Setup.cmd again.'
  }
  $script:Python = Find-Python313
  if (-not $script:Python) { Fail 'Python 3.13 was installed but cannot be found yet. Restart the PC and run Setup.cmd again.' }
}
Ok "Python: $script:Python"

# --- 3. Android tools -----------------------------------------------------------------------
Step '3/7  Android platform-tools (adb)'
$adb = Join-Path $InstallDir 'android\platform-tools\adb.exe'
$ptStamp = Join-Path $InstallDir 'android\.gadgetlens-stamp'
if ((Test-Path $adb) -and (Test-Path $ptStamp) -and ((Get-Content $ptStamp -Raw).Trim() -eq $Pins.PlatformTools.Sha1)) {
  Ok 'already installed'
} else {
  $zip = Get-VerifiedDownload $Pins.PlatformTools.Url 'SHA1' $Pins.PlatformTools.Sha1 $Pins.PlatformTools.Size
  $pt = Join-Path $InstallDir 'android\platform-tools'
  if (Test-Path $adb) { Invoke-Native $adb @('kill-server') | Out-Null }   # a running adb server locks adb.exe
  if (Test-Path $pt) { Remove-Item $pt -Recurse -Force }
  Expand-Zip $zip (Join-Path $InstallDir 'android')
  if (-not (Test-Path $adb)) { Fail 'adb.exe is missing after unpacking platform-tools.' }
  Set-Content -LiteralPath $ptStamp -Value $Pins.PlatformTools.Sha1 -Encoding ASCII
  Ok "adb: $adb"
}

# --- 4. Ghidra (optional) -------------------------------------------------------------------
Step '4/7  Ghidra (firmware analysis)'
if ($wantGhidra) { Install-Ghidra } else {
  Ok 'skipped (run Setup.cmd again and answer Yes to add it later)'
  $old = Join-Path $InstallDir 'venv\ghidra'
  if (Test-Path $old) { Remove-Item $old -Recurse -Force }   # so Claude doesn't keep a stale Ghidra server
}

# --- 5. Python environments -----------------------------------------------------------------
Step '5/7  Tool environments'
$req = Join-Path $InstallDir 'requirements'
Build-Venv 'core' @("$req\core.txt")
Build-Venv 'ios' @("$req\ios.txt")
Build-Venv 'mvt' @("$req\mvt.txt")   # Amnesty's Mobile Verification Toolkit, for the spyware check
$adbSrc = Join-Path $InstallDir 'vendor\adb-mcp'
Build-Venv 'adb' @("$req\adb.txt") -ExtraStamp ((Get-ChildItem $adbSrc -Recurse -File | Get-FileHash | ForEach-Object Hash) -join '') -After {
  param($vpy)
  $r = Invoke-Native $vpy @('-m', 'pip', 'install', '--disable-pip-version-check', '--no-input', '--no-deps', $adbSrc)
  if ($r.Code -ne 0) { Fail "installing the Android tool server failed: $($r.Output)" }
}
if ($wantGhidra) {
  Build-Venv 'ghidra' @("$req\ghidra.txt") -ExtraStamp $Pins.GhidraMcp.WheelSha256 -After {
    param($vpy)
    $r = Invoke-Native $vpy @('-m', 'pip', 'install', '--disable-pip-version-check', '--no-input', '--no-deps', $script:GhidraWheel)
    if ($r.Code -ne 0) { Fail "installing the Ghidra bridge failed: $($r.Output)" }
  }
}

# --- 6. Apple Devices (optional) ------------------------------------------------------------
Step '6/7  iPhone/iPad driver (Apple Devices)'
if (Test-AppleDriver) { Ok 'already installed' }
elseif ($wantApple) {
  if (Install-WithWinget $WingetIds.AppleDevices 'Apple Devices (Microsoft Store)' @('--source', 'msstore')) { Ok 'installed' }
  else {
    Warn 'could not install it automatically. Opening its Microsoft Store page - click Get there.'
    Start-Process "ms-windows-store://pdp/?ProductId=$($WingetIds.AppleDevices)"
  }
} else { Ok 'skipped (only needed for iPhones/iPads)' }

# --- 7. connect to Claude -------------------------------------------------------------------
Step '7/7  Skill and connections'
$register = Join-Path $InstallDir 'tools\register.py'
if ($NoRegister) { Ok 'skipped (-NoRegister)' } else {
  $found = (Invoke-Native $corePy @('-I', $register, '--find-claude')).Output.Trim()
  if (-not $found) {
    Warn 'Claude Code was not found on this PC.'
    if ($InstallClaude -or (-not $Yes -and (Ask ("Install Claude Code's command-line tool now (official installer from " +
        'claude.ai)? Say no if you use a different AI app.') $true))) {
      # In its own PowerShell, so nothing in that script can end this one.
      $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
      $r = Invoke-Native $ps @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'irm https://claude.ai/install.ps1 | iex') -Show
      if ($r.Code -ne 0) { Warn 'the Claude Code installer reported a problem (see above).' }
    }
  }
  $rargs = @('-I', $register, '--kit', $InstallDir)
  if ($ReplaceExisting) { $rargs += '--replace' }
  $r = Invoke-Native $corePy $rargs -Show
  $script:PendingForClaude = ($r.Code -eq 4)
  $script:NoClaude = ($r.Code -eq 3)
  if ($script:NoClaude) {
    Ok 'skill installed and mcp-servers.json written (Claude Code not found, so nothing registered there)'
  } elseif ($script:PendingForClaude) {
    Ok 'skill installed; tool connections listed above for Claude to add (each one needs your OK)'
  } elseif ($r.Code -ne 0) { Warn 'some tools could not be registered - see the lines above.' }
  else { Ok 'tools registered and skill installed' }
}

# --- check ----------------------------------------------------------------------------------
Step 'Checking everything (doctor)'
$dargs = @('-I', (Join-Path $InstallDir 'tools\doctor.py'))
if ($NoRegister -or $script:PendingForClaude -or $script:NoClaude) { $dargs += '--skip-claude' }
$d = Invoke-Native $corePy $dargs -Show
Say ''
if ($d.Code -eq 0 -and $script:PendingForClaude) {
  Say 'Everything is installed and working. One step left, done by Claude:' 'Green'
  Say "  run each command in $InstallDir\logs\register-commands.ps1 (you approve each), then the doctor."
  Say "Log: $script:LogFile"
  exit 4
}
if ($d.Code -eq 0) {
  Say 'GadgetLens is ready.' 'Green'
  if ($script:NoClaude) {
    Say "  Your AI app (Cursor, VS Code, Codex, Gemini CLI, Claude Desktop...): add the servers in $InstallDir\mcp-servers.json"
    Say '  to its MCP settings; the skill is in ~\.agents\skills. For Claude Code: install it from https://claude.ai/download,'
    Say '  then run Setup.cmd again.'
    Say "  More ideas: $InstallDir\START-HERE.txt"
    Say "Log: $script:LogFile"
    exit 0
  }
  Say '  1. Open Claude and go to the Code tab.'
  Say '  2. Start a NEW session (tools load when a session starts).'
  Say '  3. Plug something in and ask:  what did I just plug in?'
  Say "  Other AI apps (Cursor, VS Code, Codex, Gemini CLI...): add the servers in $InstallDir\mcp-servers.json"
  Say '  to the app''s MCP settings; the skill is also in ~\.agents\skills.'
  Say "  More ideas: $InstallDir\START-HERE.txt"
} else {
  Say 'Setup finished, but the doctor found problems (listed above with fixes).' 'Yellow'
  Say "Tip: open Claude in $InstallDir and say: 'GadgetLens setup had problems, please fix them.'" 'Yellow'
}
Say "Log: $script:LogFile"
exit $d.Code
