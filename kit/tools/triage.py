#!/usr/bin/env python3
"""One-shot device triage: identify everything on USB, classify it, check what's reachable,
and write a Markdown report. This is the automated version of the device-inspect routing.

It only reads. It calls each component's own `--list` mode (no device writes), and runs
`adb devices` only when an Android/ADB interface is actually present (so it never starts the
adb server for nothing).

Run with the kit's core Python:
  %USERPROFILE%\\GadgetLens\\venv\\core\\Scripts\\python.exe -I %USERPROFILE%\\GadgetLens\\tools\\triage.py
  ~/GadgetLens/venv/core/bin/python -I ~/GadgetLens/tools/triage.py      (macOS / Linux)
  -> writes reports\\triage-<timestamp>.md and prints the path
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

_BIN, _EXE = ("Scripts", ".exe") if sys.platform == "win32" else ("bin", "")
CORE_PY = ROOT / "venv" / "core" / _BIN / f"python{_EXE}"
USB_PY = IOS_PY = SERIAL_PY = FC_PY = CORE_PY
USB = ROOT / "servers" / "usb_inspector.py"
IOS = ROOT / "servers" / "ios_mcp.py"
SERIAL = ROOT / "servers" / "serial_mcp.py"
FC = ROOT / "servers" / "fc_inspector.py"
ADB = ROOT / "android" / "platform-tools" / f"adb{_EXE}"

ANDROID_HINTS = ("Android ADB", "Android fastboot", "MTP/PTP")
SERIAL_VIDS = {"1A86", "10C4", "0403", "067B", "2341"}  # CH340, CP210x, FTDI, Prolific, Arduino


def run_json(argv: list[str], timeout: int = 60):
    try:
        cp = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, creationflags=_NO_WINDOW)
    except Exception as e:  # noqa: BLE001 - triage must never crash on one probe
        return None, f"{type(e).__name__}: {e}"
    if cp.returncode != 0:
        return None, (cp.stderr or cp.stdout or f"exit {cp.returncode}").strip()
    try:
        return json.loads(cp.stdout), None
    except ValueError:
        return cp.stdout.strip(), None


def classify(dev: dict) -> tuple[str, str]:
    vid = (dev.get("vid") or "").upper()
    kinds = [dev.get("kind") or ""] + [f.get("kind") or "" for f in dev.get("functions") or []]
    text = " ".join(kinds)
    if vid == "05AC":
        return "iPhone/iPad", "ios-inspector tools; needs unlock + Trust; Apple Devices driver"
    if dev.get("category") == "drone":
        if "DFU" in text:
            return "Drone (firmware mode)", "flash with Betaflight/INAV Configurator or Mission Planner; props off"
        if any(h in text for h in ANDROID_HINTS):
            return "Drone (Android-based controller)", "adb tools; enable USB debugging on the controller"
        if "Mass storage" in text:
            return "Drone (storage)", "browse its footage/logs as a drive (usb-storage.ps1)"
        return "Drone / flight controller", "fc-inspector tools (fc_identify, fc_status); props off first"
    if any(h in text for h in ANDROID_HINTS):
        return "Android", "adb tools; enable USB debugging + authorize this PC"
    if "Mass storage" in text:
        return "USB storage", "it gets a drive letter — browse it with normal file tools (see usb-storage.ps1)"
    if "Serial" in text or vid in SERIAL_VIDS:
        return "Serial / UART", "serial-inspector tools (serial_list_ports / serial_query)"
    if "DFU" in text:
        return "DFU (firmware mode)", "firmware tools (esptool / dfu-util) — see README"
    if "HID" in text:
        return "HID (input)", "usb-inspector identity is usually all you need"
    return dev.get("kind") or "Other", "usb-inspector identity"


def main() -> int:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    usb, usb_err = run_json([str(USB_PY), "-I", str(USB), "--list"])
    devices = usb.get("devices", []) if isinstance(usb, dict) else []
    classes = {}
    rows = []
    for d in devices:
        cls, route = classify(d)
        classes.setdefault(cls, 0)
        classes[cls] += 1
        rows.append((d.get("summary", "?"), cls, route))

    # Reachability probes (cheap, no daemon unless Android is actually present)
    probes = {}
    ios_list, ios_err = run_json([str(IOS_PY), "-I", str(IOS), "--list"]) if IOS_PY.exists() else (None, "not installed")
    probes["iPhone/iPad (usbmux)"] = ios_list if ios_err is None else f"[{ios_err}]"
    ser_list, ser_err = run_json([str(SERIAL_PY), "-I", str(SERIAL), "--list"]) if SERIAL_PY.exists() else (None, "not installed")
    probes["Serial ports"] = (ser_list.get("ports") if isinstance(ser_list, dict) else ser_list) if ser_err is None else f"[{ser_err}]"
    fc_list, fc_err = run_json([str(FC_PY), "-I", str(FC), "--list"]) if FC_PY.exists() else (None, "not installed")
    if fc_err is None and isinstance(fc_list, dict):
        likely = [p for p in fc_list.get("ports", []) if p.get("looks_like")]
        probes["Flight-controller-looking ports (not opened)"] = likely or "none"
    else:
        probes["Flight-controller-looking ports (not opened)"] = f"[{fc_err}]"
    if any(c == "Android" for _, c, _ in rows) and ADB.exists():
        adb_out, adb_err = run_json([str(ADB), "devices", "-l"])
        probes["adb devices (started the adb server)"] = adb_out if adb_err is None else f"[{adb_err}]"

    # Build the report
    lines = [f"# Device triage — {stamp}", ""]
    lines.append(f"**{len(devices)} USB device(s)** · classes: " +
                 (", ".join(f"{k} ×{v}" for k, v in classes.items()) or "none") + "\n")
    if usb_err:
        lines.append(f"> usb-inspector error: {usb_err}\n")
    lines.append("## Devices\n")
    lines.append("| Device | Class | Route |")
    lines.append("| --- | --- | --- |")
    for summ, cls, route in rows:
        lines.append(f"| {summ} | {cls} | {route} |")
    lines.append("\n## Reachability\n")
    for name, val in probes.items():
        shown = json.dumps(val, ensure_ascii=False) if not isinstance(val, str) else val
        if len(shown) > 600:
            shown = shown[:600] + " …"
        lines.append(f"- **{name}:** {shown}")
    lines.append("\n## Raw identity\n")
    lines.append("```json")
    lines.append(json.dumps(devices, indent=2, ensure_ascii=False)[:4000])
    lines.append("```")

    out_dir = ROOT / "reports"
    out_dir.mkdir(exist_ok=True)
    report = out_dir / f"triage-{stamp}.md"
    report.write_text("\n".join(lines), encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    print(f"triage report: {report}")
    print(f"{len(devices)} device(s); classes: {dict(classes)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
