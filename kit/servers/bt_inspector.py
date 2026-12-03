#!/usr/bin/env python3
"""bt-inspector: a read-only MCP server for Bluetooth on Windows, macOS and Linux.

Tools
  * bt_status   the Bluetooth adapter and the devices paired with this computer (connected or not;
                battery levels where the OS reports them).
  * bt_scan     what's around right now over Bluetooth Low Energy: each device's maker and a plain guess
                at what it is (iPhone, AirPods, watch, fitness sensor, beacon, keyboard...), how close it
                is, and a tracker check: AirTag / Find My, Samsung SmartTag, Tile, Google Find My Device
                and DULT trackers, flagging ones separated from their owner. Repeated scans in the same
                session report trackers that keep showing up ("is something following me?").

Safety
  * Listening only: bt_scan reads advertisements that devices broadcast to everyone. It never pairs,
    connects to, or sends anything to another device.
  * Tracker sightings are kept in memory for this session only (nothing is written to disk).

Usage
  python -I bt_inspector.py                     MCP server on stdio
  python -I bt_inspector.py --status | --scan [SECONDS]     print JSON
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import subprocess
import sys
import time
from typing import Any

IS_WINDOWS = os.name == "nt"
IS_MAC = sys.platform == "darwin"
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
BASE_UUID = "-0000-1000-8000-00805f9b34fb"

COMPANIES = {  # Bluetooth SIG company identifiers (the common ones)
    0x0002: "Intel", 0x0006: "Microsoft", 0x000D: "Texas Instruments", 0x000F: "Broadcom", 0x001D: "Qualcomm",
    0x0046: "MediaTek", 0x004C: "Apple", 0x0059: "Nordic Semiconductor", 0x0075: "Samsung", 0x0087: "Garmin",
    0x009E: "Bose", 0x00E0: "Google", 0x012D: "Sony", 0x0157: "Huami (Amazfit/Zepp)", 0x0171: "Amazon",
    0x02E5: "Espressif", 0x0499: "Ruuvi",
}
SERVICES = {  # 16-bit service UUIDs -> plain meaning
    "180d": "heart-rate sensor (fitness band, chest strap, watch)", "1816": "bike speed/cadence sensor",
    "1818": "bike power meter", "1812": "keyboard, mouse or game controller", "180f": None, "180a": None,
    "fe2c": "headphones/earbuds or accessory offering Google Fast Pair", "fd6f": "phone (exposure notification)",
    "fe9f": "Google device", "feaa": "beacon (Eddystone)", "fe07": "Sonos speaker", "fcf1": "Google device",
    "fe03": "Amazon Echo / Alexa device", "fd5a": "Samsung SmartTag", "feed": "Tile tracker", "feec": "Tile tracker",
    "fd84": "Tile tracker", "fcb2": "item tracker (DULT standard)", "1826": "fitness machine (treadmill, bike)",
    "181d": "weight scale", "1810": "blood-pressure monitor", "1809": "thermometer", "181a": "environment sensor",
}
APPLE_TYPES = {0x02: "iBeacon (shop or venue beacon)", 0x05: "Apple device sharing with AirDrop",
               0x07: "AirPods or Beats headphones", 0x09: "AirPlay receiver (Apple TV, HomePod, Mac)",
               0x0C: "Apple device (Handoff)", 0x0F: "Apple device", 0x10: "iPhone, iPad, Mac or Apple Watch nearby"}


def short_uuid(u: str) -> str:
    u = u.lower()
    return u[4:8] if u.startswith("0000") and u.endswith(BASE_UUID) else u


def _tlvs(data: bytes) -> list[tuple[int, int, bytes]]:
    """Apple's manufacturer data is a run of (type, declared length, value) records."""
    out, i = [], 0
    while i + 2 <= len(data):
        t, n = data[i], data[i + 1]
        out.append((t, n, data[i + 2:i + 2 + n]))
        i += 2 + n
    return out


def decode(name: str | None, manufacturer: dict[int, bytes], service_data: dict[str, bytes],
           service_uuids: list[str]) -> dict[str, Any]:
    """Turn one advertisement into {maker, what, tracker} in plain words. Pure: tests feed it bytes."""
    sd = {short_uuid(k): bytes(v) for k, v in (service_data or {}).items()}
    su = [short_uuid(u) for u in (service_uuids or [])]
    makers = [COMPANIES.get(cid, f"company 0x{cid:04x}") for cid in manufacturer]
    out: dict[str, Any] = {"maker": makers[0] if makers else None, "what": None, "tracker": None}
    whats: list[str] = []

    apple = manufacturer.get(0x004C)
    if apple is not None:
        for t, n, _v in _tlvs(bytes(apple)):
            if t == 0x12:  # Find My (offline finding): AirTags, AirPods, iPhones, Find My accessories
                # Near its owner it sends a 2-byte record; away from its owner, the full 25-byte (0x19) key.
                out["tracker"] = {"network": "Apple Find My", "kind": "AirTag or other Find My device",
                                  "separated": n >= 22}
                whats.append("Apple Find My device (AirTag, AirPods, or a Find My accessory)")
            elif t in APPLE_TYPES:
                whats.append(APPLE_TYPES[t])
    if "fd5a" in sd or "fd5a" in su:
        out["tracker"] = {"network": "Samsung SmartThings Find", "kind": "Samsung SmartTag", "separated": None}
    if any(u in sd or u in su for u in ("feed", "feec", "fd84")):
        out["tracker"] = {"network": "Tile", "kind": "Tile tracker", "separated": None}
    if "feaa" in sd and sd["feaa"][:1] in (b"\x40", b"\x41"):
        out["tracker"] = {"network": "Google Find My Device", "kind": "Find My Device tracker (Chipolo, Pebblebee...)",
                          "separated": sd["feaa"][:1] == b"\x41"}
        whats.append("Google Find My Device tracker")
    elif "feaa" in sd:
        whats.append("beacon (Eddystone)")
    if "fcb2" in sd:
        out["tracker"] = {**(out["tracker"] or {"network": "unknown", "kind": "item tracker"}), "separated": True,
                          "standard": "DULT (unwanted-tracking alert standard)"}
    ms = manufacturer.get(0x0006)
    if ms is not None and ms[:1] == b"\x03":
        whats.append("Windows PC or Microsoft accessory (Swift Pair)")
    for u in list(sd) + su:
        if SERVICES.get(u) and SERVICES[u] not in whats and not (out["tracker"] and u in ("fd5a", "feed", "feec", "fd84", "fcb2", "feaa")):
            whats.append(SERVICES[u])
    if out["tracker"] and out["tracker"]["kind"] not in " ".join(whats):
        whats.insert(0, out["tracker"]["kind"])
    if not whats and name:
        whats.append(_guess_from_name(name))
    if not whats and out["maker"]:
        whats.append(f"{out['maker']} device")
    out["what"] = "; ".join(w for w in dict.fromkeys(whats) if w) or "unknown device (no name, no maker data)"
    return out


def _guess_from_name(name: str) -> str:
    n = name.lower()
    for pat, what in ((r"airpods|beats|buds|jbl|bose|sony wh|wf-|headphone|earbud|soundcore", "headphones or earbuds"),
                      (r"watch|band|fitbit|garmin|amazfit|mi smart|whoop|polar|coros", "watch or fitness band"),
                      (r"keyboard|mouse|mx |logi|controller|xbox|dualsense|joy-con|pro controller", "keyboard, mouse or controller"),
                      (r"tv|roku|fire|chromecast|bravia|samsung q|lg ", "TV or streaming stick"),
                      (r"car|toyota|honda|ford|bmw|tesla|audi|kia|hyundai|mazda|subaru|uconnect|sync", "car"),
                      (r"speaker|soundlink|charge|flip|boom|sonos|echo|home", "speaker"),
                      (r"iphone|galaxy|pixel|oneplus|moto|redmi|xiaomi", "phone"),
                      (r"tile|tag|chipolo|pebblebee", "item tracker"), (r"printer|hp |epson|canon", "printer"),
                      (r"tooth|brush|oral-b|sonicare", "electric toothbrush"), (r"bulb|light|lamp|govee|hue", "smart light")):
        if re.search(pat, n):
            return what
    return f"device named '{name}'"


def distance(rssi: int | None) -> str | None:
    if rssi is None:
        return None
    return ("very close (within ~1 m)" if rssi >= -55 else "nearby (a few metres)" if rssi >= -70
            else "in range (same room or next one)" if rssi >= -85 else "far (edge of range)")


# --------------------------------------------------------------------------- #
# Scanning (bleak) and the in-session tracker history
# --------------------------------------------------------------------------- #

_SIGHTINGS: dict[str, dict[str, Any]] = {}  # tracker address -> history, this session only


def _scan_hint(exc: Exception) -> str:
    text = f"{type(exc).__name__}: {exc}"
    if IS_MAC:
        return (f"{text}. macOS: allow Bluetooth for the app running this (System Settings > Privacy & Security > "
                "Bluetooth), and make sure Bluetooth is on.")
    if IS_WINDOWS:
        return f"{text}. Windows: turn Bluetooth on (Settings > Bluetooth & devices); this PC needs a Bluetooth adapter."
    return (f"{text}. Linux: Bluetooth needs BlueZ running (sudo systemctl start bluetooth) and an adapter that is "
            "powered on (bluetoothctl power on).")


def scan(seconds: float = 8.0, trackers_only: bool = False) -> dict[str, Any]:
    seconds = max(3.0, min(float(seconds), 30.0))
    try:
        from bleak import BleakScanner
    except ImportError as exc:
        return {"ok": False, "error": f"the Bluetooth library is missing ({exc}); re-run GadgetLens setup."}
    try:
        found = asyncio.run(BleakScanner.discover(timeout=seconds, return_adv=True))
    except Exception as exc:  # noqa: BLE001 - every OS words "Bluetooth is off / missing" differently
        return {"ok": False, "error": _scan_hint(exc)}
    now = time.time()
    devices, trackers = [], []
    for address, (dev, adv) in found.items():
        info = decode(adv.local_name or dev.name, dict(adv.manufacturer_data), dict(adv.service_data),
                      list(adv.service_uuids))
        rec = {"address": address, "name": adv.local_name or dev.name, "rssi": adv.rssi, "distance": distance(adv.rssi),
               **info}
        if info["tracker"]:
            h = _SIGHTINGS.setdefault(address, {"first_seen": now, "times_seen": 0})
            h["times_seen"] += 1
            h["last_seen"] = now
            rec["tracker"] = {**info["tracker"], "times_seen": h["times_seen"],
                              "minutes_since_first_seen": round((now - h["first_seen"]) / 60, 1)}
            trackers.append(rec)
        if not trackers_only or info["tracker"]:
            devices.append({k: v for k, v in rec.items() if v is not None})
    devices.sort(key=lambda d: -(d.get("rssi") or -127))
    away = [t for t in trackers if t["tracker"].get("separated")]
    persistent = [t for t in away if t["tracker"]["times_seen"] >= 2 and t["tracker"]["minutes_since_first_seen"] >= 3]
    summary = {"trackers_seen": len(trackers), "separated_from_owner": len(away), "kept_showing_up": len(persistent)}
    advice = []
    if persistent:
        advice.append("A tracker that is away from its owner has kept showing up across scans. If you have moved "
                      "between scans and it's not yours or a travel companion's, it may be travelling with you: check "
                      "bags, coat pockets and the car. iPhone: Find My > Items > Identify Found Item / tracking alerts. "
                      "Android: Settings > Safety & emergency > Unknown tracker alerts > Scan now (it can make the "
                      "tracker beep). If you feel unsafe, contact local police or a domestic-violence helpline before "
                      "removing it: it can be evidence.")
    elif away:
        advice.append("Trackers separated from their owner are common in public (lost keys, other people's bags). "
                      "To see whether one is following you: move somewhere else, then scan again in a few minutes.")
    return {"ok": True, "seconds": seconds, "count": len(found), "summary": summary, "devices": devices,
            "advice": advice, "note": "Addresses change over time (privacy), so the same device can appear under a "
                                      "new address later. macOS shows per-computer IDs instead of real addresses."}


# --------------------------------------------------------------------------- #
# Adapter and paired devices (each OS's own tool)
# --------------------------------------------------------------------------- #

def _run(argv: list[str], timeout: int = 30) -> tuple[int, str]:
    try:
        cp = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace",
                            timeout=timeout, stdin=subprocess.DEVNULL, creationflags=_NO_WINDOW)
        return cp.returncode, cp.stdout + cp.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, str(exc)


_PS_BT = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$d = @(Get-PnpDevice -Class Bluetooth | ForEach-Object {
  [pscustomobject]@{ name = $_.FriendlyName; id = $_.InstanceId; status = "$($_.Status)"; present = $_.Present }
})
ConvertTo-Json -InputObject $d -Compress
"""


def parse_windows_bt(items: list[dict[str, Any]]) -> dict[str, Any]:
    radios, paired = [], []
    for it in items:
        m = re.search(r"(?:DEV_|_)([0-9A-F]{12})(?:\\|_|$)", it.get("id") or "", re.I)
        if (it.get("id") or "").upper().startswith(("BTHENUM\\DEV_", "BTHLE\\DEV_")) and m:
            a = m.group(1).upper()
            paired.append({"name": it.get("name"), "address": ":".join(a[i:i + 2] for i in range(0, 12, 2)),
                           "type": "Bluetooth LE" if it["id"].upper().startswith("BTHLE") else "Bluetooth Classic",
                           "connected_or_ready": it.get("status") == "OK"})
        elif (it.get("id") or "").upper().startswith(("USB\\", "PCI\\", "BTH\\MS_BTHPAN")) or "radio" in str(it.get("name")).lower() \
                or "adapter" in str(it.get("name")).lower():
            radios.append({"name": it.get("name"), "status": it.get("status")})
    return {"adapters": radios, "paired": paired}


def parse_macos_bt(data: dict[str, Any]) -> dict[str, Any]:
    root = (data.get("SPBluetoothDataType") or [{}])[0]
    ctl = root.get("controller_properties", {})
    paired = []
    for key, connected in (("device_connected", True), ("device_not_connected", False)):
        for entry in root.get(key, []) or []:
            for name, props in entry.items():
                rec = {"name": name, "address": props.get("device_address"), "connected": connected,
                       "type": props.get("device_minorType")}
                bat = {k.replace("device_batteryLevel", "battery_").lower(): v for k, v in props.items()
                       if k.startswith("device_batteryLevel")}
                paired.append({**rec, **bat})
    return {"adapters": [{"name": ctl.get("controller_chipset") or "Bluetooth controller",
                          "status": "on" if ctl.get("controller_state") == "attrib_on" else ctl.get("controller_state")}],
            "paired": paired}


def parse_bluetoothctl(show: str, paired: str, connected: str) -> dict[str, Any]:
    powered = re.search(r"Powered:\s*(yes|no)", show)
    conn = set(re.findall(r"Device ([0-9A-F:]{17})", connected, re.I))
    devs = [{"name": n.strip(), "address": a, "connected": a in conn}
            for a, n in re.findall(r"Device ([0-9A-F:]{17}) (.+)", paired, re.I)]
    return {"adapters": [{"name": "BlueZ adapter", "status": ("on" if powered.group(1) == "yes" else "off")
                          if powered else "no adapter found"}] if show.strip() else [], "paired": devs}


def status() -> dict[str, Any]:
    if IS_WINDOWS:
        import base64
        enc = base64.b64encode(_PS_BT.encode("utf-16-le")).decode()
        code, out = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc], 60)
        try:
            items = json.loads(out.strip() or "[]")
        except ValueError:
            items = []
        res = parse_windows_bt(items if isinstance(items, list) else [items])
    elif IS_MAC:
        code, out = _run(["/usr/sbin/system_profiler", "SPBluetoothDataType", "-json"], 60)
        try:
            res = parse_macos_bt(json.loads(out))
        except ValueError:
            res = {"adapters": [], "paired": [], "error": out.strip()[:300]}
    else:
        code, show = _run(["bluetoothctl", "show"], 15)
        if code == 127:
            return {"ok": False, "error": "bluetoothctl (BlueZ) isn't installed, so Bluetooth can't be read here."}
        _, paired = _run(["bluetoothctl", "devices", "Paired"], 15)
        if "Device" not in paired:
            _, paired = _run(["bluetoothctl", "paired-devices"], 15)  # BlueZ before 5.65
        _, connected = _run(["bluetoothctl", "devices", "Connected"], 15)
        res = parse_bluetoothctl(show, paired, connected)
    res["ok"] = True
    if not res.get("adapters") and not res.get("paired"):
        res["note"] = "No Bluetooth adapter found on this computer (or Bluetooth is turned off)."
    return res


# --------------------------------------------------------------------------- #
# MCP server
# --------------------------------------------------------------------------- #

def serve() -> None:
    import anyio
    from mcp.server.mcpserver import MCPServer
    from mcp.types import ToolAnnotations

    ro = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True)
    server = MCPServer(
        name="bt-inspector",
        version="1.0.0",
        instructions=(
            "Bluetooth, read-only. bt_status: the adapter and paired devices. bt_scan: what's around over Bluetooth "
            "Low Energy, what each thing probably is and how close, plus a tracker check (AirTag/Find My, SmartTag, "
            "Tile, Google Find My Device): trackers separated from their owner are flagged, and ones that keep "
            "showing up across scans in this session are called out. It only listens; it never pairs or connects."
        ),
    )

    @server.tool(annotations=ro)
    async def bt_status() -> dict[str, Any]:
        """The Bluetooth adapter (on/off) and the devices paired with this computer, connected or not, with
        battery levels where the OS reports them (macOS). Read-only."""
        return await anyio.to_thread.run_sync(status)

    @server.tool(annotations=ro)
    async def bt_scan(seconds: float = 8.0, trackers_only: bool = False) -> dict[str, Any]:
        """Listen for nearby Bluetooth Low Energy devices: maker, plain guess at what each is, signal and rough
        distance, and a tracker check. Call it again a few minutes later (after moving) to see which trackers
        separated from their owner keep showing up. Listening only. Args: seconds: 3-30 (default 8);
        trackers_only: list only trackers."""
        return await anyio.to_thread.run_sync(scan, seconds, trackers_only)

    server.run()


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Bluetooth inspector (MCP server with no options).")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--status", action="store_true")
    g.add_argument("--scan", nargs="?", const=8.0, type=float, metavar="SECONDS")
    args = ap.parse_args(argv)
    if not args.status and args.scan is None:
        serve()
        return
    result = status() if args.status else scan(args.scan)
    sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False, default=str))


if __name__ == "__main__":
    main()
