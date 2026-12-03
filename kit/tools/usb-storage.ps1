<#
.SYNOPSIS
  List USB mass-storage disks plugged into this PC and the drive letters they mount as, so you
  (or Claude) can then browse the files with ordinary file tools. Read-only.

.DESCRIPTION
  .\usb-storage.ps1              # list USB disks, their volumes, drive letters, size/free
  .\usb-storage.ps1 -Drive E:   # also list the top-level files/folders on that drive

  Why this exists: Windows auto-mounts a plugged USB drive to a drive letter (E:, F:, ...). Once you
  know the letter, reading its contents is just normal file access - this script tells you the letter
  and confirms it's a USB device, nothing more. It never writes to or formats anything.
#>
param([string] $Drive)

$ErrorActionPreference = 'Stop'
$usbDisks = Get-Disk | Where-Object { $_.BusType -eq 'USB' }
if (-not $usbDisks) {
  Write-Host "No USB disks attached."
} else {
  foreach ($d in $usbDisks) {
    "{0}  [{1}]  {2:N1} GB  (disk {3})" -f $d.FriendlyName, $d.OperationalStatus, ($d.Size / 1GB), $d.Number
    Get-Partition -DiskNumber $d.Number -ErrorAction SilentlyContinue |
      Where-Object DriveLetter |
      ForEach-Object {
        $v = Get-Volume -Partition $_ -ErrorAction SilentlyContinue
        "    {0}:  label='{1}'  fs={2}  {3:N1} GB free of {4:N1} GB" -f `
          $_.DriveLetter, $v.FileSystemLabel, $v.FileSystem, ($v.SizeRemaining / 1GB), ($v.Size / 1GB)
      }
  }
}

if ($Drive) {
  $letter = $Drive.TrimEnd(':', '\')
  "`n--- top of ${letter}: ---"
  $vol = Get-Volume -DriveLetter $letter -ErrorAction SilentlyContinue
  $diskIsUsb = $false
  try {
    $part = Get-Partition -DriveLetter $letter -ErrorAction Stop
    $diskIsUsb = (Get-Disk -Number $part.DiskNumber).BusType -eq 'USB'
  } catch {}
  if (-not $vol) { "  (no such drive)" }
  elseif (-not $diskIsUsb) { "  WARNING: ${letter}: is not a USB disk - not listing (safety)." }
  else {
    Get-ChildItem "${letter}:\" -Force -ErrorAction SilentlyContinue |
      Select-Object Mode, LastWriteTime, @{n = 'Size'; e = { if ($_.PSIsContainer) { '<dir>' } else { $_.Length } } }, Name |
      Format-Table -AutoSize | Out-String
  }
}
