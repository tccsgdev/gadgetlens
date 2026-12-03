#!/usr/bin/env python3
"""usb-inspector: a read-only MCP server that answers "what is this USB device?" on Windows,
macOS and Linux.

Where the data comes from
  * Windows: the Plug and Play device list (the data Device Manager shows), read with
    PowerShell's Get-PnpDevice and Get-PnpDeviceProperty.
  * Linux: sysfs (/sys/bus/usb/devices), the kernel's own description of each device,
    its interfaces, bound drivers and the /dev nodes they created.
  * macOS: the I/O Registry (`ioreg -a -l -r -c IOUSBHostDevice`), the same data System
    Information shows.
  * Vendor and product names from the offline usb.ids database (../data/usb.ids).

Safety
  * Read-only. No tool opens a device, sends anything to a device, or changes OS state.
  * PowerShell never receives text typed by a user or a model: arguments travel as JSON in
    an environment variable, and the only instance IDs ever handed back to PowerShell are
    ones Windows itself reported. On Linux/macOS no user text reaches a command at all.

Usage
  python -I usb_inspector.py                     MCP server on stdio (what an AI app runs)
  python -I usb_inspector.py --list [--all] [--hubs]
  python -I usb_inspector.py --describe "<instance id | VID:PID>"
  python -I usb_inspector.py --lookup VID[:PID]
"""

from __future__ import annotations

import argparse
import base64
import functools
import json
import os
import plistlib
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

IS_WINDOWS = os.name == "nt"
IS_MAC = sys.platform == "darwin"
OS_LABEL = "Windows" if IS_WINDOWS else ("macOS" if IS_MAC else "Linux")
HERE = Path(__file__).resolve().parent
USB_IDS_PATH = Path(os.environ.get("USB_IDS_PATH") or HERE.parent / "data" / "usb.ids")
POWERSHELL = (
    Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
)
PS_TIMEOUT_S = 90
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# --------------------------------------------------------------------------- #
# PowerShell: fixed scripts only. Parameters arrive via $env:USB_INSPECTOR_ARGS.
# --------------------------------------------------------------------------- #

_PS_PREAMBLE = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$a = $env:USB_INSPECTOR_ARGS | ConvertFrom-Json
"""

_PS_ENUMERATE = _PS_PREAMBLE + r"""
if ($a.include_absent) { $devs = @(Get-PnpDevice) } else { $devs = @(Get-PnpDevice -PresentOnly) }
$usb = @($devs | Where-Object { $_.InstanceId -match '^(USB|USBSTOR|HID)\\' })
$keys = [string[]]@('DEVPKEY_Device_BusReportedDeviceDesc', 'DEVPKEY_Device_Parent', 'DEVPKEY_Device_LocationInfo')
$out = @(foreach ($d in $usb) {
  # One CIM call per device, keeping only rows whose DeviceID is this device. Do not batch
  # Get-PnpDeviceProperty over many IDs: it intermittently labels rows with the wrong InstanceId.
  $p = @{}
  try {
    $r = Invoke-CimMethod -InputObject $d -MethodName GetDeviceProperties -Arguments @{ devicePropertyKeys = $keys } -ErrorAction Stop
    foreach ($q in @($r.deviceProperties)) {
      if ($null -ne $q -and (-not $q.DeviceID -or $q.DeviceID -eq $d.InstanceId)) { $p[$q.KeyName] = $q.Data }
    }
  } catch { }
  [pscustomobject]@{
    id = $d.InstanceId; name = $d.FriendlyName; description = $d.Description
    class = $d.Class; manufacturer = $d.Manufacturer; service = $d.Service
    status = $d.Status; problem_code = $d.ConfigManagerErrorCode; present = $d.Present
    hardware_ids = @($d.HardwareID); compatible_ids = @($d.CompatibleID)
    bus_reported_name = $p['DEVPKEY_Device_BusReportedDeviceDesc']
    parent = $p['DEVPKEY_Device_Parent']; location = $p['DEVPKEY_Device_LocationInfo']
  }
})
ConvertTo-Json -InputObject $out -Depth 4 -Compress
"""

_PS_PROPERTIES = _PS_PREAMBLE + r"""
function ConvertTo-PlainValue($v) {
  if ($null -eq $v) { return $null }
  if ($v -is [byte[]]) { return (($v | ForEach-Object { $_.ToString('x2') }) -join '') }
  if ($v -is [datetime]) { return $v.ToString('o') }
  if ($v -is [array]) { return ,@($v | ForEach-Object { "$_" }) }
  if ($v -is [string] -or $v -is [bool] -or $v -is [int32] -or $v -is [uint32] -or $v -is [int64] -or $v -is [uint64]) { return $v }
  return "$v"
}
$want = @{}
foreach ($id in @($a.ids)) { $want[$id] = $true }
$res = @(foreach ($d in @(Get-PnpDevice | Where-Object { $want.ContainsKey($_.InstanceId) })) {
  $map = [ordered]@{}
  try {
    $r = Invoke-CimMethod -InputObject $d -MethodName GetDeviceProperties -ErrorAction Stop
    foreach ($q in @($r.deviceProperties)) {
      if ($null -ne $q -and $null -ne $q.Data -and "$($q.Data)" -ne '' -and (-not $q.DeviceID -or $q.DeviceID -eq $d.InstanceId)) {
        $map[$q.KeyName] = ConvertTo-PlainValue $q.Data
      }
    }
  } catch { $map['error'] = "$_" }
  [pscustomobject]@{ id = $d.InstanceId; properties = [pscustomobject]$map }
})
ConvertTo-Json -InputObject $res -Depth 5 -Compress
"""


def _run_powershell(script: str, args: dict[str, Any]) -> list[dict[str, Any]]:
    """Run one of the fixed scripts above and return its JSON output as a list."""
    if os.name != "nt":
        raise RuntimeError("usb-inspector reads the Windows device list, so it only runs on Windows.")
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    env = dict(os.environ, USB_INSPECTOR_ARGS=json.dumps(args))
    try:
        cp = subprocess.run(
            [str(POWERSHELL), "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
            stdin=subprocess.DEVNULL,  # never let PowerShell read the MCP stdio stream
            capture_output=True,
            env=env,
            timeout=PS_TIMEOUT_S,
            creationflags=_NO_WINDOW,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"PowerShell did not finish within {PS_TIMEOUT_S}s.") from exc
    out = cp.stdout.decode("utf-8-sig", errors="replace").strip()
    if cp.returncode != 0:
        detail = cp.stderr.decode("utf-8", errors="replace").strip() or out
        raise RuntimeError(f"PowerShell failed (exit {cp.returncode}): {detail[-2000:]}")
    if not out:
        return []
    data = json.loads(out)
    return data if isinstance(data, list) else [data]


# --------------------------------------------------------------------------- #
# usb.ids (offline vendor/product names)
# --------------------------------------------------------------------------- #

_VENDOR_LINE = re.compile(r"^([0-9a-fA-F]{4})\s+(.+?)\s*$")
_PRODUCT_LINE = re.compile(r"^\t([0-9a-fA-F]{4})\s+(.+?)\s*$")


@functools.lru_cache(maxsize=1)
def _usb_ids() -> tuple[dict[str, tuple[str, dict[str, str]]], str | None]:
    """Parse usb.ids into {VID: (vendor, {PID: product})} plus the file's version."""
    vendors: dict[str, tuple[str, dict[str, str]]] = {}
    version: str | None = None
    try:
        fh = open(USB_IDS_PATH, encoding="utf-8", errors="replace")
    except OSError:
        return vendors, None
    current: tuple[str, dict[str, str]] | None = None
    with fh:
        for line in fh:
            if line.startswith("#"):
                m = re.match(r"#\s*Version:\s*(\S+)", line)
                if m and version is None:
                    version = m.group(1)
                continue
            if not line.strip() or line.startswith("\t\t"):
                continue  # blank, or an interface line we don't need
            if line.startswith("\t"):
                m = _PRODUCT_LINE.match(line)
                if current is not None and m:
                    current[1][m.group(1).upper()] = m.group(2)
                continue
            m = _VENDOR_LINE.match(line)
            # Any other top-level line starts a later section (device classes,
            # languages, HID usages...), so stop attaching products to a vendor.
            current = (m.group(2), {}) if m else None
            if m:
                vendors[m.group(1).upper()] = current
    return vendors, version


# Makers and products that usb.ids (2026.06.26) is missing or names too generically - mostly
# drone and maker hardware. Checked against usb.ids: none of these vendors/products are in it.
_EXTRA_VENDORS = {
    "26AC": "3D Robotics (PX4 / Pixhawk)",
    "2DAE": "CubePilot (Hex)",
    "3162": "Holybro",
    "303A": "Espressif Systems",
    "2E3C": "Artery Technology",
}
_EXTRA_PRODUCTS = {
    ("1209", "5740"): "ArduPilot flight controller",
    ("1209", "5741"): "ArduPilot bootloader",
    ("1209", "4F54"): "OpenTX/EdgeTX radio (joystick)",
}

# Plain-language guesses from the IDs alone, shown to the user as `hint`. (category, text).
# Exact VID:PID first, then vendor-wide (pid None). Shared IDs say "probably".
_HINTS: dict[tuple[str, str | None], tuple[str, str]] = {
    ("0483", "5740"): ("drone", "probably a drone flight controller (Betaflight, INAV or EmuFlight on an STM32 chip); "
                                "other STM32 boards use this ID too"),
    ("0483", "DF11"): ("drone", "an STM32 chip in firmware-update (DFU) mode - often a flight controller ready to flash"),
    ("0483", "5720"): ("drone", "STM32 USB storage - often an EdgeTX/OpenTX radio transmitter showing its SD card"),
    ("2E3C", "5740"): ("drone", "possibly a flight controller on an Artery AT32 chip (some newer Betaflight boards)"),
    ("1209", "5740"): ("drone", "an ArduPilot flight controller"),
    ("1209", "5741"): ("drone", "an ArduPilot flight controller in bootloader mode"),
    ("1209", "4F54"): ("drone", "an EdgeTX/OpenTX radio transmitter in USB joystick mode (works with drone simulators)"),
    ("2CA3", None): ("drone", "a DJI product: drone, remote controller, goggles or camera"),
    ("19CF", None): ("drone", "a Parrot product: drone or controller"),
    ("26AC", None): ("drone", "a PX4 / Pixhawk flight controller"),
    ("2DAE", None): ("drone", "a CubePilot (Cube) flight controller"),
    ("3162", None): ("drone", "a Holybro flight controller or accessory"),
    ("303A", None): ("maker", "an Espressif ESP32 board with native USB (dev boards, ExpressLRS hardware)"),
    ("10C4", "EA60"): ("maker", "a CP210x USB-serial chip - common on ESP32 dev boards and ExpressLRS modules"),
    ("1A86", "7523"): ("maker", "a CH340 USB-serial chip - common on cheap dev boards and Arduino clones"),
    ("0403", "6001"): ("maker", "an FTDI USB-serial adapter - used for dev boards and wiring into flight controllers"),
}


def _hint(vid: str, pid: str | None) -> tuple[str, str] | None:
    vid = vid.upper()
    return _HINTS.get((vid, (pid or "").upper())) or _HINTS.get((vid, None))


def _lookup(vid: str, pid: str | None) -> tuple[str | None, str | None]:
    vid = vid.upper()
    pid_u = pid.upper() if pid else None
    vendors, _ = _usb_ids()
    entry = vendors.get(vid)
    vendor = entry[0] if entry else _EXTRA_VENDORS.get(vid)
    product = (entry[1].get(pid_u) if entry and pid_u else None) or (_EXTRA_PRODUCTS.get((vid, pid_u)) if pid_u else None)
    if vendor is None and product is None:
        return None, None
    return vendor, product


# --------------------------------------------------------------------------- #
# Interpreting Windows' data
# --------------------------------------------------------------------------- #

_TOP_ID = re.compile(r"^USB\\VID_([0-9A-F]{4})&PID_([0-9A-F]{4})\\([^\\]+)$", re.I)
_REV = re.compile(r"&REV_([0-9A-F]{4})", re.I)
_CLASS_ID = re.compile(
    r"^USB\\(?:Dev)?Class_([0-9A-F]{2})(?:&SubClass_([0-9A-F]{2}))?(?:&Prot_([0-9A-F]{2}))?$", re.I
)
_VIDPID_INPUT = re.compile(r"(?i)\s*(?:0x|vid_)?([0-9a-f]{4})\s*(?:[:&_\-]\s*)?(?:0x|pid_)?([0-9a-f]{4})\s*")

_USB_CLASS_NAMES = {
    0x01: "Audio",
    0x02: "Communications (CDC)",
    0x03: "HID (keyboard, mouse, gamepad, etc.)",
    0x05: "Physical interface",
    0x06: "Still image (PTP/MTP)",
    0x07: "Printer",
    0x08: "Mass storage",
    0x09: "Hub",
    0x0A: "CDC data",
    0x0B: "Smart card reader",
    0x0D: "Content security",
    0x0E: "Video (camera)",
    0x0F: "Personal healthcare",
    0x10: "Audio/video",
    0x11: "Billboard (USB-C alt-mode info)",
    0x12: "USB-C bridge",
    0xDC: "Diagnostic",
    0xE0: "Wireless controller",
    0xEF: "Miscellaneous",
    0xFE: "Application-specific",
    0xFF: "Vendor-specific",
}

_PROBLEMS = {
    1: "not configured correctly",
    3: "driver may be corrupted",
    10: "device cannot start",
    12: "not enough free resources",
    14: "needs a restart",
    18: "drivers need reinstalling",
    19: "registry configuration damaged",
    21: "Windows is removing it",
    22: "disabled in Device Manager",
    24: "not present, not working, or missing drivers",
    28: "no driver installed",
    29: "disabled by firmware",
    31: "Windows cannot load its driver",
    32: "driver service disabled",
    37: "driver failed to initialize",
    39: "driver missing or corrupted",
    43: "device reported a problem and was stopped",
    45: "not currently connected",
    48: "driver blocked",
    52: "driver signature could not be verified",
}


def _clean_list(v: Any) -> list[str]:
    if v is None:
        return []
    if isinstance(v, str):
        return [v]
    return [x for x in v if isinstance(x, str) and x]


def _problem(code: Any) -> str | None:
    if not code:
        return None
    return f"code {code}: {_PROBLEMS.get(code, 'see Device Manager for details')}"


def _usb_function(compat_ids: list[str]) -> tuple[str | None, str | None]:
    """(class code 'cc/ss/pp', plain-language kind) from Windows' compatible IDs."""
    triple: tuple[int | None, ...] | None = None
    for cid in compat_ids:
        m = _CLASS_ID.match(cid)
        if m:
            triple = tuple(int(g, 16) if g else None for g in m.groups())
            break
    upper = {x.upper() for x in compat_ids}
    return _classify(triple, mtp="USB\\MS_COMP_MTP" in upper)


def _classify(triple: tuple[int | None, ...] | None, mtp: bool = False) -> tuple[str | None, str | None]:
    """(class code 'cc/ss/pp', plain-language kind) from a USB class/subclass/protocol triple."""
    code = "/".join(f"{x:02x}" for x in triple if x is not None) if triple else None
    c, s, p = triple if triple else (None, None, None)
    if (c, s, p) == (0xFF, 0x42, 0x01):
        return code, "Android ADB (USB debugging)"
    if (c, s, p) == (0xFF, 0x42, 0x03):
        return code, "Android fastboot (bootloader)"
    if mtp or (c, s, p) == (0x06, 0x01, 0x01):
        return code, "MTP/PTP (phone or camera file transfer)"
    if (c, s) == (0xFE, 0x01):
        return code, "DFU (firmware-update mode)"
    if (c, s, p) == (0xE0, 0x01, 0x01):
        return code, "Bluetooth radio"
    if (c, s, p) in ((0xE0, 0x01, 0x03), (0xEF, 0x04, 0x01)):
        return code, "RNDIS (USB network adapter)"
    if (c, s) == (0x02, 0x02):
        return code, "Serial port (CDC-ACM)"
    if c == 0x02 and s in (0x06, 0x0D):
        return code, "USB Ethernet (CDC ECM/NCM)"
    if (c, p) == (0x08, 0x62):
        return code, "Mass storage (UAS)"
    return code, (_USB_CLASS_NAMES.get(c) if c is not None else None)


def _children_index(devs: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    idx: dict[str, list[dict[str, Any]]] = {}
    for d in devs:
        parent = d.get("parent")
        if parent:
            idx.setdefault(parent.upper(), []).append(d)
    for kids in idx.values():
        kids.sort(key=lambda x: x["id"])
    return idx


def _function_record(d: dict[str, Any], children_of: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    code, kind = _usb_function(d["compatible_ids"])
    rec: dict[str, Any] = {
        "name": d.get("name") or d.get("description"),
        "kind": kind,
        "usb_class": code,
        "windows_class": d.get("class"),
        "driver": d.get("service"),
        "status": d.get("status"),
        "problem": _problem(d.get("problem_code")),
        "instance_id": d["id"],
    }
    provides = [g.get("name") or g.get("description") for g in children_of.get(d["id"].upper(), [])]
    if any(provides):
        rec["provides"] = [x for x in provides if x]
    return rec


def _notes(
    vid: str,
    top_kind: str | None,
    top_problem: str | None,
    funcs: list[dict[str, Any]],
    hint: tuple[str, str] | None = None,
) -> list[str]:
    kinds = [f.get("kind") or "" for f in funcs] + [top_kind or ""]
    notes: list[str] = []
    if vid == "0000":
        notes.append(
            "The computer could not read this device's descriptor. Usually a bad cable, port or power problem, "
            "or the device is in a fault state."
        )
    adb = [f for f in funcs if (f.get("kind") or "").startswith("Android ADB")]
    if adb:
        if IS_WINDOWS and any(f.get("problem") for f in adb):
            notes.append(
                "Android USB debugging (ADB) interface is present but has no working driver. Install the phone "
                "maker's USB driver (Google USB Driver for Pixel, Samsung USB Driver for Galaxy), then replug."
            )
        elif IS_WINDOWS:
            notes.append(
                "Android USB debugging (ADB) interface is present and has a driver. If adb reports the device as "
                "'unauthorized', unlock the phone and tap Allow on the USB debugging prompt."
            )
        elif IS_MAC:
            notes.append(
                "Android USB debugging (ADB) interface is present (macOS needs no driver). If adb reports the "
                "device as 'unauthorized', unlock the phone and tap Allow on the USB debugging prompt."
            )
        else:
            notes.append(
                "Android USB debugging (ADB) interface is present. If adb lists it as 'no permissions', Linux "
                "needs udev rules for Android (Debian/Ubuntu: sudo apt install android-sdk-platform-tools-common), "
                "then replug. If it says 'unauthorized', unlock the phone and tap Allow."
            )
    elif any(k.startswith("MTP/PTP") for k in kinds):
        notes.append(
            "Exposes file transfer (MTP/PTP) but no ADB interface. If this is an Android phone, USB debugging is "
            "off, the phone is locked, or it is in a USB mode without debugging."
        )
    if any(k.startswith("Android fastboot") for k in kinds):
        notes.append("Device is in fastboot/bootloader mode: fastboot will see it, adb will not.")
    if any(k.startswith("DFU") for k in kinds):
        notes.append("Device is in DFU (firmware-update) mode.")
    if vid == "05AC":
        if IS_WINDOWS:
            notes.append(
                "Apple device. iPhone/iPad access needs Apple's USB driver (the Apple Devices app or iTunes); then "
                "unlock it and tap Trust."
            )
        elif IS_MAC:
            notes.append("Apple device. macOS talks to iPhones/iPads natively: unlock it and tap Trust.")
        else:
            notes.append(
                "Apple device. Linux needs the usbmuxd service to reach an iPhone/iPad (Debian/Ubuntu: sudo apt "
                "install usbmuxd); then unlock it and tap Trust."
            )
    if hint and hint[0] == "drone":
        notes.append(
            "Drone hardware. Take the propellers off before working on it over USB. The fc-inspector tools read "
            "Betaflight/INAV/ArduPilot/PX4 flight controllers; DJI gear usually shows up as storage or Android."
        )
    if top_problem:
        notes.append(f"{OS_LABEL} reports a problem with this device ({top_problem}).")
    return notes


def _device_record(
    d: dict[str, Any], children_of: dict[str, list[dict[str, Any]]]
) -> tuple[dict[str, Any], bool]:
    """Describe one physical USB device. Returns (record, is_hub)."""
    m = _TOP_ID.match(d["id"])
    assert m, d["id"]
    vid, pid, tail = m.group(1).upper(), m.group(2).upper(), m.group(3)
    vendor, product = _lookup(vid, pid)
    rev = next((r.group(1) for h in d["hardware_ids"] if (r := _REV.search(h))), None)
    code, kind = _usb_function(d["compatible_ids"])
    composite = any(c.upper() == "USB\\COMPOSITE" for c in d["compatible_ids"])
    is_hub = (code or "").startswith("09") or (d.get("service") or "").lower() in ("usbhub", "usbhub3")
    kids = children_of.get(d["id"].upper(), [])
    funcs = [] if is_hub else [_function_record(k, children_of) for k in kids]
    problem = _problem(d.get("problem_code"))
    hint = None if is_hub else _hint(vid, pid)
    notes = _notes(vid, kind, problem, funcs, hint)
    if is_hub:
        notes.insert(0, f"USB hub with {len(kids)} device(s) attached below it.")
    name = d.get("bus_reported_name") or d.get("name") or d.get("description") or product or "unknown device"
    exposes = list(dict.fromkeys(f["kind"] for f in funcs if f.get("kind"))) or ([kind] if kind else [])
    summary = f"{vid}:{pid} {vendor or 'unknown vendor'} - {name}"
    if exposes:
        summary += f" (exposes: {', '.join(exposes)})"
    if hint:
        summary += f" - {hint[1]}"
    record = {
        "summary": summary,
        "vid": vid,
        "pid": pid,
        "vendor": vendor,
        "hint": hint[1] if hint else None,
        "category": hint[0] if hint else None,
        "product_per_usb_ids": product,
        "device_reported_name": d.get("bus_reported_name"),
        "windows_name": d.get("name") or d.get("description"),
        "windows_class": d.get("class"),
        "kind": "Composite device" if composite else kind,
        "usb_class": None if composite else code,
        "driver": d.get("service"),
        "status": d.get("status"),
        "problem": problem,
        "connected": bool(d.get("present")),
        "serial": None if "&" in tail else tail,  # '&' means a Windows-generated ID, not a real serial
        "port": d.get("location"),
        "revision": rev,
        "functions": funcs,
        "notes": notes,
        "instance_id": d["id"],
    }
    return record, is_hub


def _enumerate(include_absent: bool) -> list[dict[str, Any]]:
    devs = _run_powershell(_PS_ENUMERATE, {"include_absent": bool(include_absent)})
    for d in devs:
        d["hardware_ids"] = _clean_list(d.get("hardware_ids"))
        d["compatible_ids"] = _clean_list(d.get("compatible_ids"))
        for key in ("name", "description", "bus_reported_name", "manufacturer", "location"):
            if isinstance(d.get(key), str):
                d[key] = d[key].strip() or None
    return [d for d in devs if d.get("id")]


# --------------------------------------------------------------------------- #
# Linux and macOS: both backends produce the same normalized device dicts:
#   {id, parent, vid, pid, name, manufacturer, serial, revision, port, speed,
#    dev_class (c,s,p)|None, interfaces: [{id, number, class (c,s,p), name, driver, provides}]}
# --------------------------------------------------------------------------- #

SYSFS_USB = Path("/sys/bus/usb/devices")
_DEV_NODE_DIRS = {"tty": "/dev/", "hidraw": "/dev/", "video4linux": "/dev/", "net": "network interface "}


def _read(p: Path) -> str | None:
    try:
        return p.read_text(encoding="utf-8", errors="replace").strip() or None
    except OSError:
        return None


def _hexint(s: str | None) -> int | None:
    try:
        return int(s, 16) if s else None
    except ValueError:
        return None


def _linux_mounts(mounts_text: str | None = None) -> dict[str, str]:
    if mounts_text is None:
        mounts_text = _read(Path("/proc/mounts")) or ""
    out: dict[str, str] = {}
    for line in mounts_text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].startswith("/dev/"):
            out[parts[0]] = parts[1].replace("\\040", " ")
    return out


def _linux_provides(iface_dir: Path, mounts: dict[str, str]) -> list[str]:
    """/dev nodes, disks and network interfaces the kernel created for one USB interface."""
    found: list[str] = []
    for dirpath, dirnames, _ in os.walk(iface_dir):  # followlinks=False: sysfs symlinks would loop
        here = Path(dirpath)
        depth = len(here.relative_to(iface_dir).parts)
        if depth > 7:
            dirnames[:] = []
            continue
        for d in sorted(dirnames):
            if here.name in _DEV_NODE_DIRS:
                found.append(_DEV_NODE_DIRS[here.name] + d)
            elif re.fullmatch(r"tty(USB|ACM)\d+", d) and here.name != "tty":
                found.append("/dev/" + d)
            elif here.name == "block":
                disk = f"/dev/{d}"
                parts = sorted(p.name for p in (here / d).iterdir() if p.name.startswith(d) and p.is_dir())
                where = [f"{'/dev/' + p} mounted at {mounts['/dev/' + p]}" for p in parts if "/dev/" + p in mounts]
                if disk in mounts:
                    where.insert(0, f"mounted at {mounts[disk]}")
                found.append(f"disk {disk}" + (f" ({'; '.join(where)})" if where else " (not mounted)"))
    return list(dict.fromkeys(found))


def _linux_devices(root: Path | None = None, mounts_text: str | None = None) -> list[dict[str, Any]]:
    root = root or SYSFS_USB
    mounts = _linux_mounts(mounts_text)
    devices: list[dict[str, Any]] = []
    if not root.exists():  # no USB controller at all: a container, or a VM without USB passthrough
        return []
    try:
        entries = sorted(root.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        raise RuntimeError(f"cannot read {root}: {exc}") from exc
    names = {p.name for p in entries}
    for d in entries:
        if ":" in d.name or not (d / "idVendor").exists():
            continue
        iface_dirs = sorted((p for p in entries if p.name.startswith(d.name + ":")), key=lambda p: p.name)
        interfaces = []
        for i in iface_dirs:
            drv = i / "driver"
            interfaces.append({
                "id": i.name,
                "number": _hexint(_read(i / "bInterfaceNumber")),
                "class": tuple(_hexint(_read(i / f)) for f in ("bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol")),
                "name": _read(i / "interface"),
                "driver": os.path.basename(os.readlink(drv)) if drv.is_symlink() else None,
                "provides": _linux_provides(i, mounts),
            })
        if d.name.startswith("usb"):
            parent, port = None, f"bus {_read(d / 'busnum') or d.name[3:]} (root hub)"
        else:
            bus, _, path = d.name.partition("-")
            up = d.name.rsplit(".", 1)[0] if "." in path else f"usb{bus}"
            parent, port = (up if up in names else None), f"bus {bus} port {path}"
        speed = _read(d / "speed")
        devices.append({
            "id": d.name,
            "parent": parent,
            "vid": (_read(d / "idVendor") or "0000").upper(),
            "pid": (_read(d / "idProduct") or "0000").upper(),
            "name": _read(d / "product"),
            "manufacturer": _read(d / "manufacturer"),
            "serial": _read(d / "serial"),
            "revision": (_read(d / "bcdDevice") or "").upper() or None,
            "port": port,
            "speed": f"{speed} Mbit/s" if speed else None,
            "dev_class": tuple(_hexint(_read(d / f)) for f in ("bDeviceClass", "bDeviceSubClass", "bDeviceProtocol")),
            "interfaces": interfaces,
        })
    return devices


def _linux_properties(dev_id: str, root: Path | None = None) -> dict[str, dict[str, Any]]:
    """Every readable sysfs attribute of one device and its interfaces."""
    root = root or SYSFS_USB
    out: dict[str, dict[str, Any]] = {}
    for d in sorted(p for p in root.iterdir() if p.name == dev_id or p.name.startswith(dev_id + ":")):
        props: dict[str, Any] = {}
        for f in sorted(d.iterdir(), key=lambda p: p.name):
            if f.is_symlink():
                if f.name in ("driver", "subsystem", "port"):
                    props[f.name] = os.path.basename(os.readlink(f))
                continue
            if not f.is_file():
                continue
            try:
                raw = f.read_bytes()[:2048]
            except OSError:
                continue
            try:
                props[f.name] = raw.decode("utf-8").strip()
            except UnicodeDecodeError:
                props[f.name] = raw.hex()
        out[d.name] = props
    return out


_SPEEDS = {0: "1.5 Mbit/s", 1: "12 Mbit/s", 2: "480 Mbit/s", 3: "5 Gbit/s", 4: "10 Gbit/s", 5: "20 Gbit/s"}


def _ioreg_raw() -> bytes:
    for cls in ("IOUSBHostDevice", "IOUSBDevice"):  # IOUSBDevice: macOS before 10.11
        try:
            cp = subprocess.run(["/usr/sbin/ioreg", "-a", "-l", "-r", "-c", cls], stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError(f"ioreg failed: {exc}") from exc
        if cp.returncode == 0 and cp.stdout.strip():
            return cp.stdout
    return b""


def _is_device(e: dict[str, Any]) -> bool:
    return "idVendor" in e and "idProduct" in e and "bInterfaceNumber" not in e


def _mac_provides(node: dict[str, Any]) -> tuple[str | None, list[str]]:
    """(driver class, things it provides) found below one interface in the I/O Registry."""
    driver = None
    found: list[str] = []
    stack = list(node.get("IORegistryEntryChildren") or [])
    while stack:
        e = stack.pop(0)
        if not isinstance(e, dict) or _is_device(e):
            continue
        if driver is None:
            driver = e.get("IOObjectClass") or e.get("IORegistryEntryName")
        if e.get("IOCalloutDevice"):
            found.append(str(e["IOCalloutDevice"]))
        elif e.get("BSD Name") and e.get("Whole") is True:
            found.append(f"disk /dev/{e['BSD Name']}")
        elif e.get("BSD Name") and str(e.get("BSD Name")).startswith("en"):
            found.append(f"network interface {e['BSD Name']}")
        stack.extend(e.get("IORegistryEntryChildren") or [])
    return driver, list(dict.fromkeys(found))


def _mac_interfaces(dev: dict[str, Any]) -> list[dict[str, Any]]:
    """A device's interface nodes: usually its direct children, sometimes one level below a driver."""
    out, frontier = [], list(dev.get("IORegistryEntryChildren") or [])
    for _ in range(3):
        nxt = []
        for e in frontier:
            if not isinstance(e, dict) or _is_device(e):
                continue
            if "bInterfaceNumber" in e:
                out.append(e)
            else:
                nxt.extend(e.get("IORegistryEntryChildren") or [])
        frontier = nxt
    return sorted(out, key=lambda e: e.get("bInterfaceNumber", 0))


def _mac_devices(raw: bytes | None = None) -> list[dict[str, Any]]:
    raw = _ioreg_raw() if raw is None else raw
    if not raw.strip():
        return []
    roots = plistlib.loads(raw)
    roots = roots if isinstance(roots, list) else [roots]
    seen: dict[str, dict[str, Any]] = {}
    parents: dict[str, str] = {}

    def key(e: dict[str, Any]) -> str:
        loc = e.get("locationID")
        return f"0x{loc:08x}" if isinstance(loc, int) else str(e.get("sessionID") or e.get("IORegistryEntryID"))

    def visit(e: dict[str, Any], parent: str | None) -> None:
        if not isinstance(e, dict):
            return
        if _is_device(e):
            k = key(e)
            if parent:
                parents.setdefault(k, parent)
            if k not in seen:
                interfaces = []
                for c in _mac_interfaces(e):
                        drv, provides = _mac_provides(c)
                        interfaces.append({
                            "id": f"{k}:{c.get('bInterfaceNumber')}",
                            "number": c.get("bInterfaceNumber"),
                            "class": (c.get("bInterfaceClass"), c.get("bInterfaceSubClass"), c.get("bInterfaceProtocol")),
                            "name": c.get("USB Interface Name") or c.get("kUSBString"),
                            "driver": drv,
                            "provides": provides,
                        })
                speed = e.get("Device Speed", e.get("USBSpeed"))
                seen[k] = {
                    "id": k,
                    "vid": f"{int(e['idVendor']):04X}",
                    "pid": f"{int(e['idProduct']):04X}",
                    "name": e.get("USB Product Name") or e.get("kUSBProductString") or e.get("IORegistryEntryName"),
                    "manufacturer": e.get("USB Vendor Name") or e.get("kUSBVendorString"),
                    "serial": e.get("USB Serial Number") or e.get("kUSBSerialNumberString"),
                    "revision": f"{int(e['bcdDevice']):04X}" if isinstance(e.get("bcdDevice"), int) else None,
                    "port": f"location {k}",
                    "speed": _SPEEDS.get(speed) if isinstance(speed, int) else None,
                    "dev_class": (e.get("bDeviceClass"), e.get("bDeviceSubClass"), e.get("bDeviceProtocol")),
                    "interfaces": interfaces,
                    "_raw": {k2: v for k2, v in e.items() if k2 != "IORegistryEntryChildren"},
                }
            parent = k
        for c in e.get("IORegistryEntryChildren") or []:
            visit(c, parent)

    for r in roots:
        visit(r, None)
    for k, dev in seen.items():
        dev["parent"] = parents.get(k)
    return sorted(seen.values(), key=lambda d: d["id"])


def _unix_devices() -> list[dict[str, Any]]:
    return _mac_devices() if IS_MAC else _linux_devices()


def _unix_function(i: dict[str, Any]) -> dict[str, Any]:
    triple = i.get("class")
    triple = triple if triple and triple[0] is not None else None
    code, kind = _classify(triple, mtp="MTP" in (i.get("name") or "").upper())
    rec: dict[str, Any] = {
        "name": i.get("name"),
        "kind": kind,
        "usb_class": code,
        "driver": i.get("driver"),
        "status": f"driver: {i['driver']}" if i.get("driver") else "no driver bound",
        "instance_id": i["id"],
    }
    if i.get("provides"):
        rec["provides"] = i["provides"]
    return rec


def _permission_notes(funcs: list[dict[str, Any]]) -> list[str]:
    """Linux: say so when a serial port exists but this user may not open it."""
    if IS_WINDOWS or IS_MAC:
        return []
    notes = []
    for f in funcs:
        for node in f.get("provides") or []:
            if node.startswith("/dev/tty") and os.path.exists(node) and not os.access(node, os.R_OK | os.W_OK):
                notes.append(
                    f"You don't have permission to open {node}. Add yourself to its group "
                    "(Debian/Ubuntu/Fedora: sudo usermod -aG dialout $USER; Arch: uucp), then log out and back in."
                )
    return notes


def _unix_record(d: dict[str, Any], kids: list[dict[str, Any]]) -> tuple[dict[str, Any], bool]:
    vid, pid = d["vid"], d["pid"]
    vendor, product = _lookup(vid, pid)
    dc = d.get("dev_class") or (None, None, None)
    is_hub = dc[0] == 0x09
    funcs = [] if is_hub else [_unix_function(i) for i in d.get("interfaces") or []]
    composite = len(funcs) > 1 and dc[0] in (0x00, 0xEF, None)
    code, kind = _classify(dc if dc[0] not in (None, 0x00, 0xEF) else None)
    hint = None if is_hub else _hint(vid, pid)
    notes = _notes(vid, kind, None, funcs, hint) + _permission_notes(funcs)
    if is_hub:
        notes.insert(0, f"USB hub with {len(kids)} device(s) attached below it.")
    name = d.get("name") or product or "unknown device"
    exposes = list(dict.fromkeys(f["kind"] for f in funcs if f.get("kind"))) or ([kind] if kind else [])
    summary = f"{vid}:{pid} {vendor or d.get('manufacturer') or 'unknown vendor'} - {name}"
    if exposes:
        summary += f" (exposes: {', '.join(exposes)})"
    if hint:
        summary += f" - {hint[1]}"
    record = {
        "summary": summary,
        "vid": vid,
        "pid": pid,
        "vendor": vendor,
        "hint": hint[1] if hint else None,
        "category": hint[0] if hint else None,
        "product_per_usb_ids": product,
        "device_reported_name": d.get("name"),
        "device_reported_maker": d.get("manufacturer"),
        "kind": "Composite device" if composite else (kind or (funcs[0]["kind"] if len(funcs) == 1 else None)),
        "usb_class": None if composite else code,
        "connected": True,
        "serial": d.get("serial"),
        "port": d.get("port"),
        "speed": d.get("speed"),
        "revision": d.get("revision"),
        "functions": funcs,
        "notes": notes,
        "instance_id": d["id"],
    }
    return record, is_hub


def _unix_list(include_hubs: bool) -> dict[str, Any]:
    devs = _unix_devices()
    kids_of: dict[str, list[dict[str, Any]]] = {}
    for d in devs:
        if d.get("parent"):
            kids_of.setdefault(d["parent"], []).append(d)
    records, hidden = [], 0
    for d in devs:
        rec, is_hub = _unix_record(d, kids_of.get(d["id"], []))
        if is_hub and not include_hubs:
            hidden += 1
            continue
        records.append(rec)
    records.sort(key=lambda r: (r["port"] or "", r["summary"]))
    _, version = _usb_ids()
    source = ("macOS I/O Registry (ioreg)" if IS_MAC else "Linux sysfs (/sys/bus/usb/devices)")
    result = {"count": len(records), "hidden_hubs": hidden, "devices": records,
              "source": f"{source}; names from usb.ids {version or '(file missing)'}"}
    if not IS_MAC and not SYSFS_USB.exists():
        result["note"] = ("This system shows no USB bus at all (usual inside a container or a VM without USB "
                          "passthrough), so no USB device can be seen from here.")
    return result


def _unix_describe(device: str) -> dict[str, Any]:
    devs = _unix_devices()
    text = device.strip()
    m = _VIDPID_INPUT.fullmatch(text)
    if m:
        matches = [d for d in devs if d["vid"] == m.group(1).upper() and d["pid"] == m.group(2).upper()]
    else:
        matches = [d for d in devs if d["id"].lower() == text.lower()]
    if not matches:
        return {"error": f"No connected USB device matches {text!r}.",
                "hint": "Call list_usb_devices to see current instance IDs, or pass a VID:PID such as 18d1:4ee7."}
    target = matches[0]
    kids = [d for d in devs if d.get("parent") == target["id"]]
    summary, _ = _unix_record(target, kids)
    if "_raw" in target:  # came from the macOS I/O Registry
        props = {target["id"]: _plain(target["_raw"])}
    else:  # came from Linux sysfs
        props = _linux_properties(target["id"])
    result: dict[str, Any] = {"device": summary, "properties": props}
    if len(matches) > 1:
        result["other_matches"] = [d["id"] for d in matches[1:]]
    return result


def _plain(v: Any) -> Any:
    if isinstance(v, bytes):
        return v[:512].hex()
    if isinstance(v, dict):
        return {str(k): _plain(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_plain(x) for x in v]
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v
    return str(v)


# --------------------------------------------------------------------------- #
# The three operations (shared by the MCP tools and the CLI)
# --------------------------------------------------------------------------- #


def list_devices(include_disconnected: bool = False, include_hubs: bool = False) -> dict[str, Any]:
    if not IS_WINDOWS:
        result = _unix_list(include_hubs)
        if include_disconnected:
            result["note"] = f"{OS_LABEL} doesn't remember unplugged devices; only connected ones are listed."
        return result
    devs = _enumerate(include_disconnected)
    children_of = _children_index(devs)
    records: list[dict[str, Any]] = []
    hidden_hubs = 0
    for d in devs:
        if not _TOP_ID.match(d["id"]):
            continue
        rec, is_hub = _device_record(d, children_of)
        if is_hub and not include_hubs:
            hidden_hubs += 1
            continue
        records.append(rec)
    records.sort(key=lambda r: (not r["connected"], r["port"] or "", r["summary"]))
    _, version = _usb_ids()
    return {
        "count": len(records),
        "hidden_hubs": hidden_hubs,
        "devices": records,
        "source": f"Windows Plug and Play device list (Get-PnpDevice); names from usb.ids {version or '(file missing)'}",
    }


def describe_device(device: str) -> dict[str, Any]:
    if not IS_WINDOWS:
        return _unix_describe(device)
    devs = _enumerate(True)  # include remembered devices so an unplugged one can still be described
    children_of = _children_index(devs)
    text = device.strip()
    m = _VIDPID_INPUT.fullmatch(text)
    if m:
        vid, pid = m.group(1).upper(), m.group(2).upper()
        matches = [
            d
            for d in devs
            if (t := _TOP_ID.match(d["id"])) and t.group(1).upper() == vid and t.group(2).upper() == pid
        ]
        matches.sort(key=lambda d: not d.get("present"))
    else:
        matches = [d for d in devs if d["id"].upper() == text.upper()]
    if not matches:
        return {
            "error": f"No USB device in Windows' device list matches {text!r}.",
            "hint": "Call list_usb_devices to see current instance IDs, or pass a VID:PID such as 18d1:4ee7.",
        }
    target = matches[0]
    ids = [target["id"]]
    for child in children_of.get(target["id"].upper(), []):
        ids.append(child["id"])
        ids += [g["id"] for g in children_of.get(child["id"].upper(), [])]
    props = _run_powershell(_PS_PROPERTIES, {"ids": ids})
    if _TOP_ID.match(target["id"]):
        summary, _ = _device_record(target, children_of)
    else:
        summary = _function_record(target, children_of)
    result: dict[str, Any] = {
        "device": summary,
        "windows_properties": {p["id"]: p.get("properties") or {} for p in props if p.get("id")},
    }
    if len(matches) > 1:
        result["other_matches"] = [d["id"] for d in matches[1:]]
    return result


def _hex4(s: str, label: str) -> str:
    m = re.fullmatch(rf"(?i)\s*(?:0x|{label}_)?([0-9a-f]{{1,4}})\s*", s)
    if not m:
        raise ValueError(f"{label.upper()} must be up to 4 hex digits, for example 18d1.")
    return m.group(1).upper().zfill(4)


def lookup_ids(vid: str, pid: str | None = None) -> dict[str, Any]:
    try:
        if pid is None and (m := _VIDPID_INPUT.fullmatch(vid)):
            v, p = m.group(1).upper(), m.group(2).upper()
        else:
            v, p = _hex4(vid, "vid"), (_hex4(pid, "pid") if pid else None)
    except ValueError as exc:
        return {"error": str(exc)}
    vendor, product = _lookup(v, p)
    vendors, version = _usb_ids()
    out: dict[str, Any] = {"vid": v, "pid": p, "vendor": vendor, "product": product, "usb_ids_version": version}
    if hint := _hint(v, p):
        out["hint"] = hint[1]
        out["category"] = hint[0]
    if not vendors:
        out["note"] = f"usb.ids database not found at {USB_IDS_PATH}."
    elif vendor is None:
        out["note"] = "Vendor ID is not in usb.ids (unregistered, very new, or a typo)."
    elif p and product is None:
        out["note"] = "Vendor is known; this product ID is not listed in usb.ids."
    return out


# --------------------------------------------------------------------------- #
# MCP server
# --------------------------------------------------------------------------- #


def serve() -> None:
    import anyio
    from mcp.server.mcpserver import MCPServer
    from mcp.types import ToolAnnotations

    read_only = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
    server = MCPServer(
        name="usb-inspector",
        version="1.2.0",
        instructions=(
            f"Read-only USB inspector for this {OS_LABEL} computer. Use list_usb_devices to answer 'what is "
            "plugged in' or 'what is this device': it gives vendor, product, the device's own name, driver status "
            "and what the device exposes (ADB, MTP, storage, HID, serial, DFU...), plus a plain-language `hint` "
            "for drone and maker hardware that usb.ids doesn't name (flight controllers, DJI, radios, ESP32 "
            "boards). Use describe_usb_device for the full property dump of one device, and lookup_usb_id to "
            "translate a VID/PID offline. None of these tools talk to a device or change anything."
        ),
    )

    @server.tool(annotations=read_only)
    async def list_usb_devices(include_disconnected: bool = False, include_hubs: bool = False) -> dict[str, Any]:
        """List the USB devices this computer currently sees and identify each one.

        For every physical device: vendor and product (from its VID/PID), the name the
        device reports about itself, driver and status, port, serial (when the device has
        a real one) and what it exposes, such as "Android ADB (USB debugging)", "MTP/PTP",
        "Mass storage", "Serial port" or "HID" (with the /dev node or disk on Linux/macOS),
        plus plain-language notes like a missing driver. Read-only: this reads the
        operating system's device list and never talks to the device.

        Args:
            include_disconnected: Windows only: also list remembered devices that are unplugged now.
            include_hubs: also list USB hubs (hidden by default).
        """
        return await anyio.to_thread.run_sync(list_devices, include_disconnected, include_hubs)

    @server.tool(annotations=read_only)
    async def describe_usb_device(device: str) -> dict[str, Any]:
        """Full property dump for one USB device and its interfaces.

        Windows: driver name, version and INF, install dates, container and location paths.
        Linux: every sysfs attribute. macOS: the I/O Registry entry. Use it after
        list_usb_devices when you need more detail. Read-only.

        Args:
            device: an instance_id from list_usb_devices, or a VID:PID such as "18d1:4ee7".
        """
        return await anyio.to_thread.run_sync(describe_device, device)

    @server.tool(annotations=read_only)
    async def lookup_usb_id(vid: str, pid: str | None = None) -> dict[str, Any]:
        """Translate a USB vendor ID (and optionally product ID) into names, offline.

        Works with nothing plugged in. Accepts "18d1", "0x18d1", "18d1:4ee7" or
        "VID_18D1&PID_4EE7".

        Args:
            vid: 4-hex-digit vendor ID, or a combined VID:PID.
            pid: 4-hex-digit product ID (optional).
        """
        return lookup_ids(vid, pid)

    server.run()


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Read-only USB device inspector (MCP server when run with no options).")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--list", action="store_true", help="print the device list as JSON")
    mode.add_argument("--describe", metavar="ID", help="instance id or VID:PID to describe")
    mode.add_argument("--lookup", metavar="VID[:PID]", help="look up names in usb.ids")
    ap.add_argument("--all", action="store_true", help="with --list: include remembered, unplugged devices")
    ap.add_argument("--hubs", action="store_true", help="with --list: include USB hubs")
    args = ap.parse_args(argv)

    if not (args.list or args.describe or args.lookup):
        serve()
        return
    if args.list:
        result = list_devices(args.all, args.hubs)
    elif args.describe:
        result = describe_device(args.describe)
    else:
        result = lookup_ids(args.lookup)
    sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))
    if "error" in result:
        sys.exit(1)


if __name__ == "__main__":
    main()
