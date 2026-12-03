#!/usr/bin/env python3
"""Device-free tests for usb_inspector's Linux (sysfs) and macOS (ioreg) backends.

Builds a fake /sys/bus/usb/devices tree and a fake ioreg plist with known devices (a Betaflight
flight controller, an Android phone, a USB hub with a flash drive / iPhone behind it, a CP210x
adapter) and checks the parsed result. Runs on any OS with any Python 3; no pytest needed:
  python -I tests/test_usb_unix.py      # exit 0 = all pass, 1 = a failure
"""

from __future__ import annotations

import os
import plistlib
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "servers"))
import usb_inspector as ui  # noqa: E402

PASS, FAIL = 0, 0


def check(name: str, cond: bool) -> None:
    global PASS, FAIL
    PASS, FAIL = PASS + bool(cond), FAIL + (not cond)
    print(f"  {'PASS' if cond else 'FAIL'}  {name}")


# --------------------------------------------------------------------------- #
# Linux: fake sysfs
# --------------------------------------------------------------------------- #

def write(d: Path, **attrs: str) -> None:
    d.mkdir(parents=True, exist_ok=True)
    for k, v in attrs.items():
        (d / k).write_text(v + "\n", encoding="utf-8")


def bind(iface: Path, driver_dir: Path, name: str) -> bool:
    (driver_dir / name).mkdir(parents=True, exist_ok=True)
    try:
        os.symlink(driver_dir / name, iface / "driver", target_is_directory=True)
        return True
    except OSError:  # Windows without symlink rights: driver checks are skipped
        return False


def linux_tests() -> None:
    global PASS, FAIL
    tmp = Path(tempfile.mkdtemp(prefix="usbtest-"))
    root, drivers = tmp / "devices", tmp / "drivers"
    write(root / "usb1", idVendor="1d6b", idProduct="0002", bDeviceClass="09", busnum="1", product="xHCI Host Controller")
    # Betaflight flight controller: CDC-ACM serial
    write(root / "1-1", idVendor="0483", idProduct="5740", bDeviceClass="00", bcdDevice="0200", product="SPRacingH7EXTREME",
          manufacturer="Betaflight", serial="0x8000000", speed="12")
    write(root / "1-1:1.0", bInterfaceNumber="00", bInterfaceClass="02", bInterfaceSubClass="02", bInterfaceProtocol="01")
    (root / "1-1:1.0" / "tty" / "ttyACM0").mkdir(parents=True)
    write(root / "1-1:1.1", bInterfaceNumber="01", bInterfaceClass="0a", bInterfaceSubClass="00", bInterfaceProtocol="00")
    links = bind(root / "1-1:1.0", drivers, "cdc_acm")
    # Android phone: MTP + ADB (no kernel driver on the ADB interface, which is normal on Linux)
    write(root / "1-2", idVendor="18d1", idProduct="4ee7", bDeviceClass="00", product="Pixel 8", manufacturer="Google")
    write(root / "1-2:1.0", bInterfaceNumber="00", bInterfaceClass="ff", bInterfaceSubClass="ff", bInterfaceProtocol="00",
          interface="MTP")
    write(root / "1-2:1.1", bInterfaceNumber="01", bInterfaceClass="ff", bInterfaceSubClass="42", bInterfaceProtocol="01",
          interface="ADB Interface")
    # Hub with a flash drive behind it
    write(root / "1-3", idVendor="05e3", idProduct="0610", bDeviceClass="09", product="USB2.0 Hub")
    write(root / "1-3.1", idVendor="0781", idProduct="5583", bDeviceClass="00", product="Ultra Fit", manufacturer="SanDisk")
    write(root / "1-3.1:1.0", bInterfaceNumber="00", bInterfaceClass="08", bInterfaceSubClass="06", bInterfaceProtocol="50")
    (root / "1-3.1:1.0" / "host0" / "target0:0:0" / "0:0:0:0" / "block" / "sdb" / "sdb1").mkdir(parents=True)
    bind(root / "1-3.1:1.0", drivers, "usb-storage")
    # CP210x USB-serial (usb-serial drivers put ttyUSB0 directly under the interface)
    write(root / "1-4", idVendor="10c4", idProduct="ea60", bDeviceClass="00", product="CP2102 USB to UART Bridge Controller")
    write(root / "1-4:1.0", bInterfaceNumber="00", bInterfaceClass="ff", bInterfaceSubClass="00", bInterfaceProtocol="00")
    (root / "1-4:1.0" / "ttyUSB0" / "tty" / "ttyUSB0").mkdir(parents=True)
    bind(root / "1-4:1.0", drivers, "cp210x")

    mounts = "/dev/sdb1 /media/me/SD\\040CARD vfat rw 0 0\nproc /proc proc rw 0 0\n"
    devs = {d["id"]: d for d in ui._linux_devices(root, mounts)}
    check("linux: 6 devices found (root hub, FC, phone, hub, drive, CP210x)", len(devs) == 6)
    check("linux: FC vid/pid read", (devs["1-1"]["vid"], devs["1-1"]["pid"]) == ("0483", "5740"))
    check("linux: FC parent is the root hub", devs["1-1"]["parent"] == "usb1")
    check("linux: drive parent is the hub", devs["1-3.1"]["parent"] == "1-3")
    check("linux: FC provides /dev/ttyACM0", "/dev/ttyACM0" in devs["1-1"]["interfaces"][0]["provides"])
    check("linux: CP210x ttyUSB0 found once", devs["1-4"]["interfaces"][0]["provides"] == ["/dev/ttyUSB0"])
    drive = devs["1-3.1"]["interfaces"][0]["provides"]
    check("linux: drive shows disk and mount point", drive == ["disk /dev/sdb (/dev/sdb1 mounted at /media/me/SD CARD)"])
    if links:
        check("linux: bound driver read from symlink", devs["1-1"]["interfaces"][0]["driver"] == "cdc_acm")
    else:
        print("  SKIP  driver symlink checks (no symlink rights on this machine)")

    real_root, real_devices = ui.SYSFS_USB, ui._unix_devices
    ui.SYSFS_USB = root  # list/describe now read the fake tree
    ui._unix_devices = lambda: ui._linux_devices(root, mounts)
    listing = ui._unix_list(include_hubs=False)
    recs = {r["instance_id"]: r for r in listing["devices"]}
    check("linux list: hubs hidden by default (root hub + hub)", listing["hidden_hubs"] == 2 and listing["count"] == 4)
    fc = recs["1-1"]
    check("linux list: FC hint mentions Betaflight", "Betaflight" in (fc["hint"] or ""))
    check("linux list: FC exposes a serial port", any(f["kind"] == "Serial port (CDC-ACM)" for f in fc["functions"]))
    check("linux list: FC is composite (2 interfaces)", fc["kind"] == "Composite device")
    check("linux list: props-off note on the FC", any("propellers off" in n for n in fc["notes"]))
    phone = recs["1-2"]
    kinds = [f["kind"] for f in phone["functions"]]
    check("linux list: phone shows MTP and ADB", "MTP/PTP (phone or camera file transfer)" in kinds
          and "Android ADB (USB debugging)" in kinds)
    check("linux list: phone gets no drone hint (negative control)", phone["hint"] is None)
    check("linux list: drive is mass storage", recs["1-3.1"]["kind"] == "Mass storage")
    check("linux describe by VID:PID", ui._unix_describe("0483:5740")["device"]["instance_id"] == "1-1")
    props = ui._unix_describe("1-1")["properties"]
    check("linux describe dumps sysfs attributes", props["1-1"].get("product") == "SPRacingH7EXTREME" and "1-1:1.0" in props)
    check("linux describe unknown id -> error", "error" in ui._unix_describe("9-9"))


if os.name == "nt":  # sysfs names contain ":", which Windows file names cannot
    print("  SKIP  Linux sysfs tests (run them on Linux or macOS)")
else:
    linux_tests()

# --------------------------------------------------------------------------- #
# macOS: fake ioreg -a -l -r -c IOUSBHostDevice output
# --------------------------------------------------------------------------- #

def iface(num: int, cls: tuple[int, int, int], *children: dict) -> dict:
    return {"IOObjectClass": "IOUSBHostInterface", "bInterfaceNumber": num, "bInterfaceClass": cls[0],
            "bInterfaceSubClass": cls[1], "bInterfaceProtocol": cls[2], "IORegistryEntryChildren": list(children)}


def dev(vid: int, pid: int, loc: int, name: str, cls: int, *children: dict, **extra) -> dict:
    d = {"IOObjectClass": "IOUSBHostDevice", "idVendor": vid, "idProduct": pid, "locationID": loc,
         "USB Product Name": name, "bDeviceClass": cls, "bDeviceSubClass": 0, "bDeviceProtocol": 0,
         "bcdDevice": 0x0200, "Device Speed": 1, "IORegistryEntryChildren": list(children)}
    d.update(extra)
    return d


iphone = dev(0x05AC, 0x12A8, 0x14210000, "iPhone", 0,
             iface(0, (6, 1, 1)), iface(1, (255, 254, 2)), **{"USB Vendor Name": "Apple Inc."})
hub = dev(0x05E3, 0x0610, 0x14200000, "USB2.0 Hub", 9,
          iface(0, (9, 0, 0), {"IOObjectClass": "AppleUSB20Hub", "IORegistryEntryChildren": [
              {"IOObjectClass": "AppleUSB20HubPort", "IORegistryEntryChildren": [iphone]}]}))
fc_mac = dev(0x0483, 0x5740, 0x14100000, "SPRacingH7EXTREME", 0,
             {"IOObjectClass": "AppleUSBHostCompositeDevice"},
             iface(0, (2, 2, 1), {"IOObjectClass": "AppleUSBACMControl"}),
             iface(1, (10, 0, 0), {"IOObjectClass": "AppleUSBACMData", "IORegistryEntryChildren": [
                 {"IOObjectClass": "IOSerialBSDClient", "IOCalloutDevice": "/dev/cu.usbmodem0x80000001"}]}),
             **{"USB Vendor Name": "Betaflight"})
stick = dev(0x0781, 0x5583, 0x14300000, "Ultra Fit", 0,
            iface(0, (8, 6, 80), {"IOObjectClass": "IOUSBMassStorageDriver", "IORegistryEntryChildren": [
                {"IOObjectClass": "IOMedia", "BSD Name": "disk4", "Whole": True, "IORegistryEntryChildren": [
                    {"IOObjectClass": "IOMedia", "BSD Name": "disk4s1", "Whole": False}]}]}))
raw = plistlib.dumps([fc_mac, hub, iphone, stick])  # -r prints nested devices as roots too

mdevs = {d["id"]: d for d in ui._mac_devices(raw)}
check("mac: 4 devices, iPhone not duplicated", len(mdevs) == 4)
check("mac: iPhone's parent is the hub", mdevs["0x14210000"]["parent"] == "0x14200000")
check("mac: FC vid/pid as 4-hex", (mdevs["0x14100000"]["vid"], mdevs["0x14100000"]["pid"]) == ("0483", "5740"))
mfc_if = mdevs["0x14100000"]["interfaces"]
check("mac: FC interfaces found past the composite driver", [i["number"] for i in mfc_if] == [0, 1])
check("mac: FC serial callout device found", mfc_if[1]["provides"] == ["/dev/cu.usbmodem0x80000001"])
check("mac: driver class read", mfc_if[1]["driver"] == "AppleUSBACMData")
check("mac: drive whole disk only", mdevs["0x14300000"]["interfaces"][0]["provides"] == ["disk /dev/disk4"])
check("mac: hub interface does not swallow the iPhone", mdevs["0x14200000"]["interfaces"][0]["provides"] == [])
check("mac: empty ioreg output -> no devices", ui._mac_devices(b"") == [])
rec, is_hub = ui._unix_record(mdevs["0x14200000"], [mdevs["0x14210000"]])
check("mac record: hub detected", is_hub and "1 device(s)" in rec["notes"][0])
rec, _ = ui._unix_record(mdevs["0x14210000"], [])
check("mac record: iPhone shows Apple note", any("Apple device" in n for n in rec["notes"]))
check("mac record: speed decoded", rec["speed"] == "12 Mbit/s")
ui._unix_devices = lambda: ui._mac_devices(raw)  # describe now reads the fake I/O Registry, on any OS
mdesc = ui._unix_describe("0483:5740")
check("mac describe by VID:PID", mdesc["device"]["instance_id"] == "0x14100000")
check("mac describe dumps I/O Registry properties",
      mdesc["properties"]["0x14100000"].get("USB Product Name") == "SPRacingH7EXTREME")

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
