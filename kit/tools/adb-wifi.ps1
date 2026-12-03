<#
.SYNOPSIS
  Put an Android phone on Wi-Fi so every adb tool works with no cable.

.DESCRIPTION
  This script only sets up or tears down the wireless LINK. Once the phone is
  connected, the adb MCP server's ~90 tools (pull files, screenshot, logcat,
  install, etc.) target it automatically - this script does not duplicate them.

  It fills the two gaps the adb MCP does not cover: 'pair' (Android 11+ first
  time) and 'tcpip' (the USB-first path). The MCP already has 'connect' and
  'disconnect', so after pairing you can connect from either this script or the
  MCP's connect tool.

  ------------------------------------------------------------------------
  PATH A - Android 11+ , no cable ever (recommended):
    1. Phone: Settings > Developer options > Wireless debugging > ON
    2. Tap "Pair device with pairing code".
       It shows a 6-digit code and an IP:PORT (this is the PAIRING port).
    3. .\adb-wifi.ps1 -Pair <ip:pairingPort> -Code <6 digits>
    4. Go back to the Wireless debugging screen and read "IP address & Port"
       (this is a DIFFERENT, connect port).
    5. .\adb-wifi.ps1 -Connect <ip:connectPort>

  PATH B - any Android, needs ONE cable connection first:
    1. Plug in via USB, accept "Allow USB debugging" on the phone.
    2. .\adb-wifi.ps1 -Tcpip          (flips adb to TCP on port 5555)
    3. Unplug the cable.
    4. .\adb-wifi.ps1 -Connect <phone-ip>:5555
       (phone IP: Settings > About phone > Status, or your router)

  MANAGE:
    .\adb-wifi.ps1 -Status            list connected devices (adb devices -l)
    .\adb-wifi.ps1 -Disconnect        drop all wireless devices
  ------------------------------------------------------------------------

  After -Connect the phone appears as <ip>:<port>. If a USB phone is ALSO
  attached, pass that serial (serial="<ip>:<port>") to the adb MCP tools so they
  act on the right one. Both this script and the MCP share the one local adb
  server (port 5037), so a device connected here is instantly visible to the MCP.
#>
param(
  [string] $Pair,
  [string] $Code,
  [string] $Connect,
  [switch] $Tcpip,
  [switch] $Status,
  [switch] $Disconnect,
  [switch] $Help
)

$ErrorActionPreference = 'Stop'
$adb = Join-Path (Split-Path $PSScriptRoot -Parent) 'android\platform-tools\adb.exe'
if (-not (Test-Path $adb)) { throw "adb not found at $adb (re-run Setup.cmd)" }

$usage = @'
adb-wifi.ps1 - connect an Android phone over Wi-Fi so the adb tools work with no cable.

Android 11+ (no cable):
  1. Phone: Settings > Developer options > Wireless debugging > ON
  2. Tap "Pair device with pairing code" -> shows a 6-digit code + an IP:PORT (pairing port)
  3. .\adb-wifi.ps1 -Pair <ip:pairingPort> -Code <6 digits>
  4. Back on the Wireless debugging screen read "IP address & Port" (a different, connect port)
  5. .\adb-wifi.ps1 -Connect <ip:connectPort>

Older Android (one USB connection first):
  1. Plug in via USB, accept "Allow USB debugging"
  2. .\adb-wifi.ps1 -Tcpip
  3. Unplug
  4. .\adb-wifi.ps1 -Connect <phone-ip>:5555

Manage:
  .\adb-wifi.ps1 -Status        list connected devices
  .\adb-wifi.ps1 -Disconnect    drop all wireless devices

After -Connect the phone shows up as <ip>:<port>; every adb MCP tool then targets it.
The adb MCP also has its own 'connect' tool, so step 5 / step 4 can be done there instead.
'@

if ($Help -or (-not ($Pair -or $Connect -or $Tcpip -or $Status -or $Disconnect))) {
  Write-Host $usage
  return
}

if ($Pair) {
  if (-not $Code) { throw "-Pair also needs -Code <6-digit pairing code from the phone>" }
  Write-Host "Pairing with $Pair ..."
  & $adb pair $Pair $Code
}
if ($Tcpip) {
  Write-Host "Switching adb to TCP/IP on port 5555 (the USB cable must be connected right now) ..."
  & $adb tcpip 5555
  Write-Host "Done. Unplug the cable, then:  .\adb-wifi.ps1 -Connect <phone-ip>:5555"
}
if ($Connect) {
  Write-Host "Connecting to $Connect ..."
  & $adb connect $Connect
  Write-Host "--- adb devices ---"
  & $adb devices -l
}
if ($Status) {
  & $adb devices -l
}
if ($Disconnect) {
  & $adb disconnect
  Write-Host "Disconnected all wireless devices."
}
