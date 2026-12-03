#!/usr/bin/env python3
"""Radio-free tests for bt_inspector: advertisement decoding (Apple, Samsung, Tile, Google, DULT,
Microsoft), the tracker-persistence logic with a fake scanner, and the per-OS paired-device parsers.

  python -I tests/test_bt_inspector.py      # exit 0 = all pass, 1 = a failure
"""

from __future__ import annotations

import sys
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "servers"))
import bt_inspector as bi  # noqa: E402

PASS, FAIL = 0, 0


def check(name: str, cond: bool) -> None:
    global PASS, FAIL
    PASS, FAIL = PASS + bool(cond), FAIL + (not cond)
    print(f"  {'PASS' if cond else 'FAIL'}  {name}")


def svc(short: str) -> str:
    return f"0000{short}-0000-1000-8000-00805f9b34fb"


AIRTAG_AWAY = bytes([0x12, 0x19, 0x10]) + bytes(22) + bytes([0x01, 0x00])   # full 25-byte key: separated
AIRTAG_NEAR = bytes([0x12, 0x02, 0x24, 0x01])                               # 2-byte record: with its owner
IPHONE = bytes([0x10, 0x05, 0x01, 0x18, 0x44, 0x55, 0x66])                   # Nearby Info
AIRPODS = bytes([0x07, 0x19]) + bytes(25)                                    # proximity pairing

d = bi.decode(None, {0x004C: AIRTAG_AWAY}, {}, [])
check("AirTag away from owner -> tracker, separated", d["tracker"]["network"] == "Apple Find My" and d["tracker"]["separated"] is True)
d = bi.decode(None, {0x004C: AIRTAG_NEAR}, {}, [])
check("Find My near owner -> tracker, not separated", d["tracker"]["separated"] is False)
d = bi.decode(None, {0x004C: IPHONE}, {}, [])
check("iPhone Nearby Info -> no tracker (negative control)", d["tracker"] is None and "iPhone" in d["what"])
check("Apple maker named", d["maker"] == "Apple")
check("AirPods recognised", "AirPods" in bi.decode(None, {0x004C: AIRPODS}, {}, [])["what"])
check("two Apple records in one advert both read", "iPhone" in bi.decode(None, {0x004C: IPHONE + AIRTAG_NEAR}, {}, [])["what"]
      and bi.decode(None, {0x004C: IPHONE + AIRTAG_NEAR}, {}, [])["tracker"] is not None)
check("truncated Apple data doesn't crash", bi.decode(None, {0x004C: bytes([0x12])}, {}, [])["tracker"] is None)

d = bi.decode(None, {0x0075: b"\x42\x09"}, {svc("fd5a"): b"\x10\x00\x01"}, [])
check("Samsung SmartTag via FD5A service data", d["tracker"]["kind"] == "Samsung SmartTag")
check("Samsung phone (no FD5A) is not a tag (negative control)", bi.decode("Galaxy S24", {0x0075: b"\x42\x09"}, {}, [])["tracker"] is None)
check("Tile via FEED service UUID", bi.decode("Tile", {}, {}, [svc("feed")])["tracker"]["network"] == "Tile")
d = bi.decode(None, {}, {svc("feaa"): b"\x41" + bytes(20)}, [])
check("Google Find My Device separated (frame 0x41)", d["tracker"]["network"] == "Google Find My Device" and d["tracker"]["separated"])
check("Google FMDN with owner (0x40) not separated", bi.decode(None, {}, {svc("feaa"): b"\x40" + bytes(20)}, [])["tracker"]["separated"] is False)
check("plain Eddystone beacon is not a tracker", bi.decode(None, {}, {svc("feaa"): b"\x10\x00"}, [])["tracker"] is None)
check("DULT advert marks separated", bi.decode(None, {}, {svc("fcb2"): b"\x01\x02"}, [])["tracker"]["separated"] is True)
check("heart-rate service -> fitness device", "heart-rate" in bi.decode(None, {}, {}, [svc("180d")])["what"])
check("Microsoft Swift Pair", "Swift Pair" in bi.decode(None, {0x0006: b"\x03\x00\x80"}, {}, [])["what"])
check("name-only guess: headphones", bi.decode("JBL Tune 760NC", {}, {}, [])["what"] == "headphones or earbuds")
check("unknown company id shown in hex", bi.decode(None, {0x1234: b"\x00"}, {}, [])["maker"] == "company 0x1234")
check("nothing at all -> unknown device", bi.decode(None, {}, {}, [])["what"].startswith("unknown"))
check("distance labels", bi.distance(-50).startswith("very close") and bi.distance(-90).startswith("far"))

# --- scan() with a fake bleak: persistence across scans ------------------------------------
class Adv:
    def __init__(self, md, sd=None, su=None, name=None, rssi=-60):
        self.manufacturer_data, self.service_data, self.service_uuids = md, sd or {}, su or []
        self.local_name, self.rssi = name, rssi


class Dev:
    name = None


class FakeScanner:
    @staticmethod
    async def discover(timeout, return_adv):
        return {"AA:AA": (Dev(), Adv({0x004C: AIRTAG_AWAY})), "BB:BB": (Dev(), Adv({0x004C: IPHONE}, rssi=-40))}


sys.modules["bleak"] = types.SimpleNamespace(BleakScanner=FakeScanner)
clock = [1_000_000.0]
bi.time = types.SimpleNamespace(time=lambda: clock[0])
r1 = bi.scan(3)
check("scan: 2 devices, 1 tracker", r1["ok"] and r1["count"] == 2 and r1["summary"]["trackers_seen"] == 1)
check("scan: first sighting is not 'kept showing up'", r1["summary"]["kept_showing_up"] == 0 and r1["advice"])
clock[0] += 300
r2 = bi.scan(3)
t = next(x for x in r2["devices"] if x["address"] == "AA:AA")["tracker"]
check("scan: second sighting 5 min later counted", t["times_seen"] == 2 and t["minutes_since_first_seen"] == 5.0)
check("scan: persistent separated tracker called out", r2["summary"]["kept_showing_up"] == 1 and "travelling with you" in r2["advice"][0])
check("scan: trackers_only filter", [x["address"] for x in bi.scan(3, trackers_only=True)["devices"]] == ["AA:AA"])
check("scan: strongest signal first", r1["devices"][0]["address"] == "BB:BB")


class BrokenScanner:
    @staticmethod
    async def discover(timeout, return_adv):
        raise OSError("No Bluetooth adapters found.")


sys.modules["bleak"] = types.SimpleNamespace(BleakScanner=BrokenScanner)
r = bi.scan(3)
check("scan: no adapter -> friendly error, not a crash", r["ok"] is False and "No Bluetooth adapters" in r["error"])

# --- paired-device parsers --------------------------------------------------------------------
win = bi.parse_windows_bt([
    {"name": "Intel(R) Wireless Bluetooth(R)", "id": "USB\\VID_8087&PID_0026\\5&1", "status": "OK"},
    {"name": "WH-1000XM4", "id": "BTHENUM\\DEV_A1B2C3D4E5F6\\7&2&0&BLUETOOTHDEVICE_A1B2C3D4E5F6", "status": "OK"},
    {"name": "MX Keys", "id": "BTHLE\\DEV_112233445566\\7&3&0&112233445566", "status": "Unknown"},
    {"name": "Microsoft Bluetooth Enumerator", "id": "BTH\\MS_BTHBRB\\7&1", "status": "OK"},
])
check("windows: 2 paired devices with addresses", [p["address"] for p in win["paired"]] == ["A1:B2:C3:D4:E5:F6", "11:22:33:44:55:66"])
check("windows: LE vs Classic and connected state", win["paired"][1]["type"] == "Bluetooth LE" and win["paired"][1]["connected_or_ready"] is False)
check("windows: adapter found", any("Intel" in a["name"] for a in win["adapters"]))
mac = bi.parse_macos_bt({"SPBluetoothDataType": [{
    "controller_properties": {"controller_state": "attrib_on", "controller_chipset": "BCM_4387"},
    "device_connected": [{"AirPods Pro": {"device_address": "AA:BB:CC:00:11:22", "device_minorType": "Headphones",
                                          "device_batteryLevelLeft": "80%", "device_batteryLevelRight": "75%"}}],
    "device_not_connected": [{"Magic Mouse": {"device_address": "AA:BB:CC:00:11:33"}}]}]})
check("macOS: adapter on", mac["adapters"][0]["status"] == "on")
check("macOS: AirPods battery levels", mac["paired"][0]["battery_left"] == "80%" and mac["paired"][0]["connected"])
check("macOS: not-connected device listed", mac["paired"][1] == {"name": "Magic Mouse", "address": "AA:BB:CC:00:11:33",
                                                                 "connected": False, "type": None})
lin = bi.parse_bluetoothctl("Controller 00:1A:7D:DA:71:13 (public)\n\tPowered: yes\n",
                            "Device 11:22:33:44:55:66 JBL Flip 5\nDevice AA:BB:CC:DD:EE:FF Pixel Watch\n",
                            "Device AA:BB:CC:DD:EE:FF Pixel Watch\n")
check("linux: powered adapter, 2 paired, 1 connected", lin["adapters"][0]["status"] == "on" and len(lin["paired"]) == 2
      and [p["connected"] for p in lin["paired"]] == [False, True])
check("linux: no controller -> no adapters", bi.parse_bluetoothctl("", "", "")["adapters"] == [])

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
