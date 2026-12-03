<#
.SYNOPSIS
  Run esptool (ESP8266/ESP32 firmware over serial) from the firmware venv. Thin passthrough.

.DESCRIPTION
  Read/inspect examples (safe):
    .\esptool.ps1 --port COM5 chip-id
    .\esptool.ps1 --port COM5 flash-id
    .\esptool.ps1 --port COM5 read-flash 0 0x400000 firmware-dump.bin   # DUMP firmware to a file

  Then analyze the dump with Ghidra headless:
    .\ghidra-headless.ps1 -Binary firmware-dump.bin

  WRITING to a chip (write-flash / erase-flash) is destructive and permanent - only run it when you
  mean to reflash the device. dfu-util (for STM/generic DFU chips) is not included; flash drone flight
  controllers with Betaflight Configurator, INAV Configurator or Mission Planner instead.
#>
# ($args is a PowerShell automatic variable, so the passthrough gets its own name.)
param([Parameter(ValueFromRemainingArguments = $true)] [string[]] $EspArgs)

$esptool = Join-Path (Split-Path $PSScriptRoot -Parent) 'venv\core\Scripts\esptool.exe'
if (-not (Test-Path $esptool)) { throw "esptool not found at $esptool (re-run Setup.cmd)" }
if (-not $EspArgs -or $EspArgs.Count -eq 0) {
  Write-Host "Pass esptool arguments, e.g.:  .\esptool.ps1 --port COM5 flash-id"
  & $esptool --help
  return
}
& $esptool @EspArgs
