<#
.SYNOPSIS
  Run GhidraMCP headless on a binary - no Ghidra window, no clicks. Ghidra loads in-process
  via PyGhidra, imports and analyzes the file, and serves its 30 tools over a local HTTP MCP
  endpoint that a Claude chat (or any MCP client) can connect to.

.EXAMPLE
  .\ghidra-headless.ps1 -Binary 'C:\path\to\firmware.bin'
  .\ghidra-headless.ps1 -Binary 'C:\path\to\app.so' -Port 8765 -Project 'C:\work\gh-proj'

  Then add this to your MCP client as a remote/streamable-http server:
      http://127.0.0.1:<Port>/mcp
  Leave this window open while you work; press Ctrl+C to stop and release the file.
#>
param(
  [Parameter(Mandatory = $true)] [string] $Binary,
  [int] $Port = 8765,
  [string] $Project,          # omit for a throwaway temp project (changes discarded)
  [switch] $NoAnalyze
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$py = "$root\venv\ghidra\Scripts\python.exe"
$ghidra = (Get-ChildItem "$root\ghidra" -Directory -Filter 'ghidra_*_PUBLIC' -ErrorAction SilentlyContinue |
  Sort-Object Name -Descending | Select-Object -First 1).FullName

if (-not (Test-Path -LiteralPath $Binary)) { throw "Binary not found: $Binary" }
if (-not $ghidra) { throw "Ghidra is not installed in $root\ghidra. Re-run Setup.cmd and say Yes to Ghidra." }
if (-not (Test-Path $py)) { throw "Ghidra bridge venv missing: $py (re-run Setup.cmd)" }

# JDK: the one the installer chose (ghidra\java-home.txt), else JAVA_HOME, else the newest Temurin JDK.
$jdk = $null
$pinned = Join-Path $root 'ghidra\java-home.txt'
if (Test-Path $pinned) { $jdk = (Get-Content $pinned -Raw).Trim() }
if (-not $jdk -or -not (Test-Path "$jdk\bin\java.exe")) { $jdk = [Environment]::GetEnvironmentVariable('JAVA_HOME', 'Machine') }
if (-not $jdk -or -not (Test-Path "$jdk\bin\java.exe")) {
  $jdk = (Get-ChildItem "$env:ProgramFiles\Eclipse Adoptium" -Directory -Filter 'jdk-*' -ErrorAction SilentlyContinue |
    Sort-Object Name -Descending | Select-Object -First 1).FullName
}
if (-not $jdk) { throw 'No Java (JDK) found. Re-run Setup.cmd and say Yes to Ghidra; it installs Java too.' }
$env:JAVA_HOME = $jdk
$env:GHIDRA_INSTALL_DIR = $ghidra
$env:PATH = "$jdk\bin;$env:PATH"

$cliArgs = @('-I', '-m', 'ghidra_mcp', '--headless',
  '--binary', $Binary,
  '--ghidra-install-dir', $ghidra,
  '--transport', 'streamable-http', '--mcp-host', '127.0.0.1', '--mcp-port', "$Port")
if ($Project) { $cliArgs += @('--project', $Project) } else { $cliArgs += '--discard' }
if ($NoAnalyze) { $cliArgs += '--no-analyze' }

Write-Host "Analyzing : $Binary"
Write-Host "Ghidra    : $ghidra  (JDK: $jdk)"
Write-Host "MCP URL   : http://127.0.0.1:$Port/mcp   <- add this in your MCP client"
Write-Host "Analysis runs as the server starts; tools answer 'still loading' until it finishes."
Write-Host "Ctrl+C to stop. The HTTP server is localhost-only (decline any Windows firewall prompt)."
Write-Host ''
& $py @cliArgs
