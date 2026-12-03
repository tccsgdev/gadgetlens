# GadgetLens one-line installer for Windows:
#   irm https://raw.githubusercontent.com/tccsgdev/gadgetlens/main/get.ps1 | iex
#
# Downloads the newest release zip, checks it against the SHA-256 published with the release, unpacks
# it to a temporary folder and runs its installer (install.ps1), which copies GadgetLens to
# %USERPROFILE%\GadgetLens. The temporary folder is deleted afterwards. Run it again to upgrade.
#
# To install a specific zip instead (a mirror, an older version, a local file), set GADGETLENS_ZIP to its
# URL or path first; its SHA-256 is then read from the same location + ".sha256".
#
# Setup options (e.g. -Yes -Ghidra no -AppleDevices no -InstallClaude) can be passed like this:
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/tccsgdev/gadgetlens/main/get.ps1))) -Yes -Ghidra no

& {
  $setupArgs = @($args)
  $ErrorActionPreference = 'Stop'
  $ProgressPreference = 'SilentlyContinue'   # the progress bar makes downloads very slow in Windows PowerShell
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

  $zipSource = if ($env:GADGETLENS_ZIP) { $env:GADGETLENS_ZIP } else {
    'https://github.com/tccsgdev/gadgetlens/releases/latest/download/GadgetLens.zip' }
  $work = Join-Path ([IO.Path]::GetTempPath()) ('gadgetlens-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
  New-Item -ItemType Directory -Path $work | Out-Null

  function Save-GadgetFile([string] $From, [string] $To) {
    if ($From -match '^https?://') { Invoke-WebRequest -Uri $From -OutFile $To -UseBasicParsing }
    else { Copy-Item -LiteralPath $From -Destination $To }
  }

  try {
    if (-not [Environment]::Is64BitOperatingSystem) { throw 'GadgetLens needs 64-bit Windows 10 or 11.' }
    Write-Host "Downloading GadgetLens from $zipSource ..."
    $zip = Join-Path $work 'GadgetLens.zip'
    Save-GadgetFile $zipSource $zip
    Save-GadgetFile "$zipSource.sha256" "$zip.sha256"
    $expected = ((Get-Content -LiteralPath "$zip.sha256" -Raw).Trim() -split '\s+')[0].ToUpperInvariant()
    $actual = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($expected -notmatch '^[0-9A-F]{64}$' -or $actual -ne $expected) {
      throw "the download does not match its published SHA-256 (expected $expected, got $actual). Nothing was installed."
    }
    Write-Host "SHA-256 OK ($actual)"
    Expand-Archive -LiteralPath $zip -DestinationPath $work -Force
    $setup = Get-ChildItem -LiteralPath $work -Directory | ForEach-Object { Join-Path $_.FullName 'install.ps1' } |
      Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $setup) { throw 'install.ps1 was not found in the downloaded zip.' }
    $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    # A separate PowerShell, so the installer's own exit codes and settings never touch this window.
    & $ps -NoProfile -ExecutionPolicy Bypass -File $setup @setupArgs
    $code = $LASTEXITCODE
    if ($code -eq 4) { Write-Host 'Claude will finish connecting the tools (see the message above).' -ForegroundColor Yellow }
    elseif ($code -ne 0) { Write-Host "Setup ended with code $code (see the messages above)." -ForegroundColor Yellow }
  } catch {
    Write-Host "GadgetLens setup stopped: $($_.Exception.Message)" -ForegroundColor Red
    $global:LASTEXITCODE = 1   # lets scripts and CI see the failure
  } finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
  }
} @args
