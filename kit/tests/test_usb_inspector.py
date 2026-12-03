#!/usr/bin/env python3
"""Device-free tests for usb_inspector's pure logic: the usb.ids parser, VID/PID lookup, the
USB-function classifier, and input parsing. No device and no PowerShell needed.

Run with any Python 3 (no pytest dependency):
  python -I tests\\test_usb_inspector.py      # exit 0 = all pass, 1 = a failure
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "servers"))
import usb_inspector as ui  # noqa: E402

PASS, FAIL = 0, 0


def check(name: str, cond: bool) -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS  {name}")
    else:
        FAIL += 1
        print(f"  FAIL  {name}")


# usb.ids parsed and has a version
vendors, version = ui._usb_ids()
check("usb.ids parsed (vendors present)", bool(vendors) and len(vendors) > 1000)
check("usb.ids version string present", isinstance(version, str) and version is not None)

# Known vendor/product lookups
check("18D1 -> Google", ui._lookup("18D1", None)[0] == "Google Inc.")
check("05AC -> Apple", ui._lookup("05AC", None)[0] == "Apple, Inc.")
check("1A86 -> QinHeng (CH340 vendor)", ui._lookup("1A86", None)[0] == "QinHeng Electronics")
# Positive control: a bogus VID must NOT resolve — proves lookups can fail, not just always-pass
check("unknown VID returns no vendor", ui._lookup("ZZZZ", None) == (None, None))

# USB-function classifier: the ADB interface triple is the key Android signal
code, kind = ui._usb_function(["USB\\Class_FF&SubClass_42&Prot_01"])
check("ADB interface -> 'Android ADB'", (kind or "").startswith("Android ADB"))
_, fastboot = ui._usb_function(["USB\\Class_FF&SubClass_42&Prot_03"])
check("fastboot interface -> 'Android fastboot'", (fastboot or "").startswith("Android fastboot"))

# Input parsing
check("VID:PID input parses", bool(ui._VIDPID_INPUT.fullmatch("18d1:4ee7")))
check("0x-prefixed VID:PID parses", bool(ui._VIDPID_INPUT.fullmatch("0x1a86:7523")))
check("lookup_ids bad input -> error", "error" in ui.lookup_ids("zztop"))
check("lookup_ids 1a86:7523 -> CH340 product", ui.lookup_ids("1a86:7523").get("product") == "CH340 serial converter")

# Drone / maker overlay: fills what usb.ids is missing, never overrides what it has
check("26AC (not in usb.ids) -> 3D Robotics via overlay", (ui._lookup("26AC", None)[0] or "").startswith("3D Robotics"))
check("1209:5740 -> ArduPilot product via overlay", ui._lookup("1209", "5740")[1] == "ArduPilot flight controller")
check("usb.ids still wins where it has a name (0483:5740)", ui._lookup("0483", "5740")[1] == "Virtual COM Port")
check("0483:5740 hint mentions Betaflight", "Betaflight" in ui.lookup_ids("0483:5740").get("hint", ""))
check("DJI vendor-wide hint (any PID)", ui.lookup_ids("2ca3:0123").get("category") == "drone")
check("Pixel phone gets no drone hint (negative control)", "hint" not in ui.lookup_ids("18d1:4ee7"))
check("unknown VID still unknown with overlay (negative control)", ui._lookup("FFF0", "1234") == (None, None))
notes = ui._notes("2CA3", None, None, [], ui._hint("2CA3", "0001"))
check("drone note includes the props-off reminder", any("propellers off" in n for n in notes))

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
