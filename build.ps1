<#
.SYNOPSIS
  Package kit\ into dist\GadgetLens-<version>.zip (one zip for Windows, macOS and Linux).
  The work is done by build.py (privacy check, line endings, Unix permissions, SHA-256);
  this wrapper just finds Python on Windows.

.EXAMPLE
  .\build.ps1
#>
$ErrorActionPreference = 'Stop'
$py = Get-Command py.exe -ErrorAction SilentlyContinue
if ($py) { & $py.Source -3 (Join-Path $PSScriptRoot 'build.py') } else { & python (Join-Path $PSScriptRoot 'build.py') }
exit $LASTEXITCODE
