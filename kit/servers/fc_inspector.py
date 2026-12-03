#!/usr/bin/env python3
"""fc-inspector: an MCP server that reads drone flight controllers over USB.

It speaks the two protocols hobby flight controllers use on their USB port:
  * MSP (MultiWii Serial Protocol): Betaflight, INAV, EmuFlight, QuickSilver.
  * MAVLink: ArduPilot and PX4 (Pixhawk, Cube, Holybro, Matek...).

Writing a Betaflight/INAV config is supported (fc_cli_write) when the install enables it
(GADGETLENS_FC_ALLOW_WRITE=1, the default full-access build). Some walls do not move in either mode:
  * MSP: every request is built by msp_frame(), which refuses any message ID that is not on the
    fixed read-only list below. There is NO code path that sends an MSP "set" message, so no tool
    can arm the craft, spin a motor or push RC over MSP.
  * MAVLink: only listens for heartbeats and sends *read* requests (parameter list/read, log list,
    autopilot-version). No ArduPilot/PX4 parameter writes, no arming, no missions, no motor tests.
  * fc_cli_read runs one command from a fixed read-only allow-list and never saves.
  * fc_cli_write (only when enabled) runs Betaflight/INAV config commands (set, feature, serial,
    aux, resource, led, vtx, defaults, ...). It REFUSES motor tests, ESC programming and bootloader/
    flash commands in every mode; those belong in Configurator, with props off. save=false (default)
    leaves the CLI without persisting. Never use it to defeat Remote ID or other safety/legal features.
  * Connections are one-shot: open, ask, close. Nothing is kept open between calls.

Not proven on real hardware yet: the protocol code is checked against byte-exact fakes in
tests/test_fc_inspector.py, not against a live flight controller.

Usage
  python -I fc_inspector.py                     MCP server on stdio
  python -I fc_inspector.py --list              serial ports, marked if they look like a flight controller
  python -I fc_inspector.py --identify COM5     identify the flight controller on COM5
                                                (Linux: /dev/ttyACM0, macOS: /dev/cu.usbmodem...)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
import time
from typing import Any

os.environ.setdefault("MAVLINK20", "1")  # must be set before pymavlink is imported

# --------------------------------------------------------------------------- #
# Which serial ports look like a flight controller
# --------------------------------------------------------------------------- #

_FC_IDS: dict[tuple[str, str | None], str] = {
    ("0483", "5740"): "probably Betaflight/INAV/EmuFlight (STM32 virtual COM port)",
    ("2E3C", "5740"): "possibly Betaflight on an Artery AT32 chip",
    ("1209", "5740"): "ArduPilot",
    ("1209", "5741"): "ArduPilot bootloader (not running firmware)",
    ("26AC", None): "PX4 / Pixhawk",
    ("2DAE", None): "CubePilot (ArduPilot or PX4)",
    ("3162", None): "Holybro (ArduPilot or PX4)",
}
_UART_BRIDGES = {"10C4": "CP210x", "1A86": "CH340", "0403": "FTDI"}


def _looks_like(vid: str | None, pid: str | None) -> str | None:
    if not vid:
        return None
    vid, pid = vid.upper(), (pid or "").upper()
    return _FC_IDS.get((vid, pid)) or _FC_IDS.get((vid, None))


def list_ports() -> dict[str, Any]:
    from serial.tools import list_ports as lp

    ports = []
    for p in lp.comports():
        vid = f"{p.vid:04X}" if p.vid is not None else None
        pid = f"{p.pid:04X}" if p.pid is not None else None
        entry = {"port": p.device, "description": p.description, "vid": vid, "pid": pid,
                 "looks_like": _looks_like(vid, pid)}
        if not entry["looks_like"] and vid in _UART_BRIDGES:
            entry["note"] = (f"{_UART_BRIDGES[vid]} USB-serial adapter: could be a dev board, an ExpressLRS module, "
                             "or a flight controller wired through a UART adapter")
        ports.append(entry)
    ports.sort(key=lambda e: (e["looks_like"] is None, e["port"]))
    return {"ok": True, "count": len(ports), "ports": ports,
            "reminder": "Propellers off before connecting a drone to the PC."}


# --------------------------------------------------------------------------- #
# MSP v1 (Betaflight / INAV / EmuFlight)
# --------------------------------------------------------------------------- #

MSP = {
    "API_VERSION": 1,
    "FC_VARIANT": 2,
    "FC_VERSION": 3,
    "BOARD_INFO": 4,
    "BUILD_INFO": 5,
    "NAME": 10,
    "STATUS": 101,
    "ATTITUDE": 108,
    "ANALOG": 110,
    "BATTERY_STATE": 130,
}
READ_ONLY_MSP = frozenset(MSP.values())  # the ONLY message IDs this server will ever send

_VARIANTS = {"BTFL": "Betaflight", "INAV": "INAV", "EMUF": "EmuFlight", "QUIC": "QuickSilver",
             "CLFL": "Cleanflight", "BAFL": "Baseflight"}
_SENSOR_BITS = {0: "accelerometer", 1: "barometer", 2: "compass (magnetometer)", 3: "GPS", 4: "rangefinder",
                5: "gyro"}


def msp_frame(cmd: int, payload: bytes = b"") -> bytes:
    """Encode an MSP v1 request. Refuses anything that is not a known read-only message."""
    if cmd not in READ_ONLY_MSP:
        raise ValueError(f"MSP message {cmd} is not on the read-only list; refusing to send it.")
    if len(payload) > 255:
        raise ValueError("MSP v1 payload too long")
    chk = len(payload) ^ cmd
    for b in payload:
        chk ^= b
    return b"$M<" + bytes([len(payload), cmd]) + payload + bytes([chk & 0xFF])


def msp_parse(buf: bytes) -> tuple[list[tuple[int, bytes, bool]], bytes]:
    """Pull complete MSP v1 replies out of `buf`.

    Returns ([(cmd, payload, is_error_reply), ...], leftover_bytes). Frames with a bad
    checksum are dropped, so garbage on the line can never be mistaken for data.
    """
    frames: list[tuple[int, bytes, bool]] = []
    i = 0
    while True:
        start = buf.find(b"$M", i)
        if start < 0 or len(buf) - start < 6:
            return frames, (buf[start:] if start >= 0 else b"")
        direction = buf[start + 2:start + 3]
        if direction not in (b">", b"!"):
            i = start + 2
            continue
        size, cmd = buf[start + 3], buf[start + 4]
        end = start + 5 + size + 1
        if len(buf) < end:
            return frames, buf[start:]
        payload = buf[start + 5:start + 5 + size]
        chk = size ^ cmd
        for b in payload:
            chk ^= b
        if (chk & 0xFF) == buf[end - 1]:
            frames.append((cmd, bytes(payload), direction == b"!"))
            i = end
        else:
            i = start + 2  # bad checksum: skip this header and keep scanning


def _ascii(b: bytes) -> str:
    return b.split(b"\x00", 1)[0].decode("ascii", "replace").strip()


def _u16(p: bytes, off: int) -> int | None:
    return struct.unpack_from("<H", p, off)[0] if len(p) >= off + 2 else None


def _i16(p: bytes, off: int) -> int | None:
    return struct.unpack_from("<h", p, off)[0] if len(p) >= off + 2 else None


def _lp_string(p: bytes, off: int) -> tuple[str | None, int]:
    """Length-prefixed string at `off`; returns (text, next_offset)."""
    if len(p) <= off:
        return None, off
    n = p[off]
    if len(p) < off + 1 + n:
        return None, len(p)
    return _ascii(p[off + 1:off + 1 + n]), off + 1 + n


def decode_msp(cmd: int, p: bytes) -> dict[str, Any]:
    """Turn one MSP reply into plain fields. Unknown/short payloads come back as hex."""
    try:
        if cmd == MSP["API_VERSION"] and len(p) >= 3:
            return {"msp_protocol": p[0], "api_version": f"{p[1]}.{p[2]}"}
        if cmd == MSP["FC_VARIANT"] and len(p) >= 4:
            code = _ascii(p[:4])
            return {"firmware": _VARIANTS.get(code, code), "firmware_code": code}
        if cmd == MSP["FC_VERSION"] and len(p) >= 3:
            return {"firmware_version": f"{p[0]}.{p[1]}.{p[2]}"}
        if cmd == MSP["BOARD_INFO"] and len(p) >= 4:
            out: dict[str, Any] = {"board_id": _ascii(p[:4])}
            if (rev := _u16(p, 4)) is not None:
                out["hardware_revision"] = rev
            if len(p) > 8:  # Betaflight 4.x: board type, capabilities, then length-prefixed strings
                target, off = _lp_string(p, 8)
                board, off = _lp_string(p, off)
                maker, off = _lp_string(p, off)
                out.update({k: v for k, v in (("target", target), ("board_name", board), ("manufacturer_id", maker)) if v})
            return out
        if cmd == MSP["BUILD_INFO"] and len(p) >= 19:
            out = {"build_date": _ascii(p[:11]), "build_time": _ascii(p[11:19])}
            if len(p) >= 26:
                out["git_revision"] = _ascii(p[19:26])
            return out
        if cmd == MSP["NAME"]:
            return {"craft_name": _ascii(p) or None}
        if cmd == MSP["STATUS"] and len(p) >= 10:
            sensors = _u16(p, 4) or 0
            flags = struct.unpack_from("<I", p, 6)[0]
            return {
                "loop_time_us": _u16(p, 0),
                "i2c_errors": _u16(p, 2),
                "sensors": [name for bit, name in _SENSOR_BITS.items() if sensors & (1 << bit)],
                # Mode flags are numbered by the board's own mode list; on Betaflight/INAV ARM is the
                # first entry, so bit 0 means armed. Treat it as a strong hint, not a guarantee.
                "armed_hint": bool(flags & 1),
            }
        if cmd == MSP["ANALOG"] and len(p) >= 7:
            out = {
                "battery_volts": round(p[0] / 10, 1),
                "used_mah": _u16(p, 1),
                "rssi_percent": round((_u16(p, 3) or 0) * 100 / 1023),
                "current_amps": round((_i16(p, 5) or 0) / 100, 2),
            }
            if (v := _u16(p, 7)) is not None:
                out["battery_volts"] = round(v / 100, 2)
            return out
        if cmd == MSP["ATTITUDE"] and len(p) >= 6:
            return {"roll_deg": (_i16(p, 0) or 0) / 10, "pitch_deg": (_i16(p, 2) or 0) / 10, "heading_deg": _i16(p, 4)}
        if cmd == MSP["BATTERY_STATE"] and len(p) >= 9:
            out = {"cells": p[0], "capacity_mah": _u16(p, 1), "battery_volts": round(p[3] / 10, 1),
                   "used_mah": _u16(p, 4), "current_amps": round((_u16(p, 6) or 0) / 100, 2),
                   "state": {0: "ok", 1: "warning", 2: "critical", 3: "not present", 4: "init"}.get(p[8], p[8])}
            if (v := _u16(p, 9)) is not None:
                out["battery_volts"] = round(v / 100, 2)
            return out
    except (struct.error, IndexError):
        pass
    return {"raw_hex": p.hex()}


def msp_session(ser: Any, cmds: list[int], timeout_s: float = 0.6) -> dict[int, tuple[bytes, bool]]:
    """Send each read-only request on an open port and collect the replies by message ID."""
    replies: dict[int, tuple[bytes, bool]] = {}
    buf = b""
    for cmd in cmds:
        ser.write(msp_frame(cmd))
        deadline = time.monotonic() + timeout_s
        while cmd not in replies and time.monotonic() < deadline:
            chunk = ser.read(256)
            if not chunk:
                continue
            frames, buf = msp_parse(buf + chunk)
            for c, payload, err in frames:
                replies[c] = (payload, err)
    return replies


def _open(port: str, baud: int) -> Any:
    import serial

    return serial.Serial(port, baud, timeout=0.05, write_timeout=1)


def _busy_hint(exc: Exception) -> str:
    text = str(exc)
    if os.name != "nt" and ("Permission denied" in text or "Errno 13" in text):
        return (f"{text} - this user may not open serial ports. Linux: sudo usermod -aG dialout $USER (Arch: uucp), "
                "then log out and back in.")
    if "Resource busy" in text or "Errno 16" in text:
        return (f"{text} - another program has the port open. Close Betaflight/INAV Configurator, Mission Planner "
                "or QGroundControl. On Linux, ModemManager can grab flight controllers too: "
                "sudo systemctl stop ModemManager, then try again.")
    if "Access is denied" in text or "PermissionError" in text or "could not open port" in text:
        return (f"{text} - another program has the port open. Close Betaflight/INAV Configurator, "
                "Mission Planner or QGroundControl and try again.")
    return text


def msp_identify(port: str, baud: int = 115200) -> dict[str, Any] | None:
    """MSP identity of the board on `port`, or None if nothing answers MSP."""
    with _open(port, baud) as ser:
        ser.reset_input_buffer()
        first = msp_session(ser, [MSP["API_VERSION"]], timeout_s=0.8)
        if MSP["API_VERSION"] not in first:
            return None
        rest = msp_session(ser, [MSP[k] for k in ("FC_VARIANT", "FC_VERSION", "BOARD_INFO", "BUILD_INFO", "NAME")])
    out: dict[str, Any] = {"protocol": "MSP"}
    for cmd, (payload, err) in {**first, **rest}.items():
        if not err:
            out.update(decode_msp(cmd, payload))
    return out


def msp_status(port: str, baud: int = 115200) -> dict[str, Any]:
    with _open(port, baud) as ser:
        ser.reset_input_buffer()
        got = msp_session(ser, [MSP[k] for k in ("STATUS", "ANALOG", "BATTERY_STATE", "ATTITUDE")])
    if not got:
        return {"ok": False, "error": "No MSP reply. Not a Betaflight/INAV board, or the port is busy."}
    out: dict[str, Any] = {"ok": True, "protocol": "MSP"}
    for cmd, (payload, err) in got.items():
        if not err:
            out.update(decode_msp(cmd, payload))
    return out


# --------------------------------------------------------------------------- #
# Betaflight / INAV text CLI (allow-listed, read-only commands)
# --------------------------------------------------------------------------- #

_CLI_ALLOWED = frozenset({
    "version", "status", "diff", "diff all", "dump", "dump all", "tasks", "resource", "resource show",
    "resource show all", "feature", "serial", "aux", "map", "mixer", "vtxtable", "get", "help",
})
_CLI_GET = re.compile(r"^get [a-z0-9_]{1,64}$")


def cli_command_allowed(command: str) -> str | None:
    """Normalised command if it is on the read-only allow-list, else None."""
    cmd = " ".join(command.strip().lower().split())
    if cmd in _CLI_ALLOWED or _CLI_GET.fullmatch(cmd):
        return cmd
    return None


def cli_read(port: str, command: str, read_seconds: float = 8.0, baud: int = 115200) -> dict[str, Any]:
    cmd = cli_command_allowed(command)
    if cmd is None:
        return {"ok": False, "error": (
            f"{command!r} is not on the read-only list. Allowed: {', '.join(sorted(_CLI_ALLOWED))}, or "
            "'get <setting>'. Changing settings is left to Betaflight/INAV Configurator.")}
    read_seconds = max(1.0, min(float(read_seconds), 30.0))
    with _open(port, baud) as ser:
        ser.reset_input_buffer()
        ser.write(b"#")
        banner = _read_until_quiet(ser, 1.5, 0.4)
        if b"CLI" not in banner and not banner.rstrip().endswith(b"#"):
            return {"ok": False, "error": "No CLI prompt. Not a Betaflight/INAV board, or another program has it."}
        ser.write(cmd.encode("ascii") + b"\r\n")
        raw = _read_until_quiet(ser, read_seconds, 1.0)
        ser.write(b"exit\r\n")  # leave the CLI without saving; the board restarts
        time.sleep(0.2)
    text = raw.decode("utf-8", "replace").replace("\r\n", "\n")
    lines = text.split("\n")
    if lines and lines[0].strip().lower() == cmd:
        lines = lines[1:]  # drop the board's echo of our command
    while lines and lines[-1].strip() in ("#", ""):
        lines.pop()
    return {"ok": True, "command": cmd, "output": "\n".join(lines),
            "note": "Left the CLI with 'exit' (no save), so the board restarted."}


def _read_until_quiet(ser: Any, max_s: float, quiet_s: float) -> bytes:
    data = bytearray()
    deadline = time.monotonic() + max_s
    last = time.monotonic()
    while time.monotonic() < deadline:
        chunk = ser.read(4096)
        if chunk:
            data += chunk
            last = time.monotonic()
        elif data and time.monotonic() - last > quiet_s:
            break
    return bytes(data)


def _clean_cli(raw: bytes, echoed: str) -> str:
    """Decode a CLI reply and drop the board's echo of our command and the trailing prompt."""
    text = raw.decode("utf-8", "replace").replace("\r\n", "\n")
    lines = text.split("\n")
    if lines and lines[0].strip().lower() == echoed.strip().lower():
        lines = lines[1:]
    while lines and lines[-1].strip() in ("#", ""):
        lines.pop()
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Betaflight / INAV config writes (off unless GADGETLENS_FC_ALLOW_WRITE=1)
# --------------------------------------------------------------------------- #

# Config-change verbs a Betaflight/INAV CLI normally accepts. `set` alone covers almost every tuning
# value; the rest are the structural ones people change by hand. Deliberately excluded: anything that
# spins a motor, runs an ESC, or drops the board to a flashing bootloader (see _CLI_WRITE_DENY).
_CLI_WRITE_VERBS = frozenset({
    "set", "save", "defaults", "feature", "beeper", "beacon", "serial", "aux", "adjrange", "rxrange",
    "rxfail", "map", "mixer", "smix", "servo", "led", "color", "mode_color", "vtx", "vtxtable",
    "profile", "rateprofile", "resource", "timer", "dma", "bind_rx",
})
# Refused in BOTH modes: these spin motors / program ESCs / reboot to a bootloader for flashing. Motor
# tests with an AI agent are how people get hurt; flashing belongs in Configurator with props off.
_CLI_WRITE_DENY = frozenset({"motor", "escprog", "dfu", "bl", "msc", "reboot"})


def fc_write_enabled() -> bool:
    """True only when the install turned on config writes (kitconfig sets this in the full-access build)."""
    return os.environ.get("GADGETLENS_FC_ALLOW_WRITE", "").strip().lower() in ("1", "true", "yes")


def cli_command_writable(command: str) -> str | None:
    """Whitespace-normalised command (original case kept, e.g. craft names) if it may run in a write
    session, else None. A read-only command is fine here too; a motor/flash verb is refused."""
    cmd = " ".join(command.strip().split())
    if not cmd:
        return None
    verb = cmd.split()[0].lower()
    if verb in _CLI_WRITE_DENY:
        return None
    if verb in _CLI_WRITE_VERBS or cli_command_allowed(cmd) is not None:
        return cmd
    return None


def cli_write(port: str, commands: Any, save: bool = False, read_seconds: float = 6.0,
              baud: int = 115200) -> dict[str, Any]:
    """Run one or more Betaflight/INAV config commands in the CLI. save=True persists (board reboots);
    save=False leaves without persisting (a dry run). Refuses motor/flash commands and is a no-op when
    writes are disabled."""
    if not fc_write_enabled():
        return {"ok": False, "error": "Config writes are disabled on this install. Set "
                "GADGETLENS_FC_ALLOW_WRITE=1 (the full-access build) to enable fc_cli_write."}
    if isinstance(commands, str):
        commands = [commands]
    if not isinstance(commands, (list, tuple)) or not commands:
        return {"ok": False, "error": "Give a list of one or more CLI commands."}
    checked: list[str] = []
    for c in commands:
        ok = cli_command_writable(str(c))
        if ok is None:
            return {"ok": False, "error": f"{c!r} is not an allowed config command. Motor tests, ESC "
                    "programming and bootloader/flash commands are refused here (and in every mode); use "
                    "Betaflight/INAV Configurator for those, with the propellers off."}
        checked.append(ok)
    read_seconds = max(1.0, min(float(read_seconds), 30.0))
    results: list[dict[str, str]] = []
    with _open(port, baud) as ser:
        ser.reset_input_buffer()
        ser.write(b"#")
        banner = _read_until_quiet(ser, 1.5, 0.4)
        if b"CLI" not in banner and not banner.rstrip().endswith(b"#"):
            return {"ok": False, "error": "No CLI prompt. Not a Betaflight/INAV board, or another program has it."}
        for c in checked:
            ser.write(c.encode("ascii", "replace") + b"\r\n")
            results.append({"command": c, "output": _clean_cli(_read_until_quiet(ser, read_seconds, 0.6), c)})
        if save:
            ser.write(b"save\r\n")  # writes EEPROM and reboots the board
            results.append({"command": "save", "output": _clean_cli(_read_until_quiet(ser, read_seconds, 0.6), "save")})
        else:
            ser.write(b"exit\r\n")  # leave without persisting; the board restarts
        time.sleep(0.2)
    note = ("Saved to the board, which rebooted; the changes persist."
            if save else "Left the CLI WITHOUT saving (the board restarted), so nothing persisted. "
            "Call again with save=true once the values look right.")
    return {"ok": True, "commands": checked, "saved": bool(save), "results": results, "note": note}


# --------------------------------------------------------------------------- #
# MAVLink (ArduPilot / PX4)
# --------------------------------------------------------------------------- #

_AUTOPILOTS = {3: "ArduPilot", 12: "PX4", 0: "generic", 8: "none (not a flight controller)"}
_VEHICLES = {1: "fixed-wing plane", 2: "quadcopter", 3: "coaxial helicopter", 4: "helicopter", 10: "ground rover",
             11: "boat", 12: "submarine", 13: "hexacopter", 14: "octocopter", 15: "tricopter", 19: "VTOL",
             20: "VTOL", 21: "VTOL", 22: "VTOL", 29: "dodecacopter", 6: "ground control station",
             18: "onboard companion computer", 26: "gimbal", 27: "ADS-B receiver", 30: "camera"}
_STATES = {0: "uninitialised", 1: "booting", 2: "calibrating", 3: "standby (ready, not flying)",
           4: "active (armed / flying)", 5: "critical", 6: "emergency", 7: "powering off", 8: "terminating"}
_FW_TYPES = {0: "dev", 64: "alpha", 128: "beta", 192: "release candidate", 255: "official release"}


def decode_heartbeat(hb: Any) -> dict[str, Any]:
    return {
        "protocol": "MAVLink",
        "autopilot": _AUTOPILOTS.get(hb.autopilot, f"type {hb.autopilot}"),
        "vehicle": _VEHICLES.get(hb.type, f"type {hb.type}"),
        "armed": bool(hb.base_mode & 128),  # MAV_MODE_FLAG_SAFETY_ARMED
        "state": _STATES.get(hb.system_status, f"state {hb.system_status}"),
        "mavlink_version": hb.mavlink_version,
    }


def decode_fw_version(v: int) -> dict[str, Any]:
    return {"firmware_version": f"{(v >> 24) & 0xFF}.{(v >> 16) & 0xFF}.{(v >> 8) & 0xFF}",
            "firmware_type": _FW_TYPES.get(v & 0xFF, f"type {v & 0xFF}")}


def _mav(port: str, baud: int) -> Any:
    from pymavlink import mavutil

    return mavutil.mavlink_connection(port, baud=baud, source_system=255, source_component=190,
                                      autoreconnect=False)


def mav_identify(port: str, baud: int = 115200, listen_s: float = 4.0) -> dict[str, Any] | None:
    from pymavlink import mavutil

    m = _mav(port, baud)
    try:
        hb = m.wait_heartbeat(timeout=listen_s)
        if hb is None:
            return None
        out = decode_heartbeat(hb)
        try:
            out["flight_mode"] = m.flightmode
        except Exception:  # noqa: BLE001 - mode names are a nicety
            pass
        m.mav.command_long_send(m.target_system, m.target_component, mavutil.mavlink.MAV_CMD_REQUEST_MESSAGE, 0,
                                mavutil.mavlink.MAVLINK_MSG_ID_AUTOPILOT_VERSION, 0, 0, 0, 0, 0, 0)
        av = m.recv_match(type="AUTOPILOT_VERSION", blocking=True, timeout=3)
        if av is None:  # older firmware: the capabilities request
            m.mav.command_long_send(m.target_system, m.target_component,
                                    mavutil.mavlink.MAV_CMD_REQUEST_AUTOPILOT_CAPABILITIES, 0, 1, 0, 0, 0, 0, 0, 0)
            av = m.recv_match(type="AUTOPILOT_VERSION", blocking=True, timeout=3)
        if av is not None:
            out.update(decode_fw_version(av.flight_sw_version))
            out["board_version"] = av.board_version
        st = m.recv_match(type="SYS_STATUS", blocking=True, timeout=2)
        if st is not None:
            if st.voltage_battery not in (0, 65535):
                out["battery_volts"] = round(st.voltage_battery / 1000, 2)
            if st.battery_remaining >= 0:
                out["battery_percent"] = st.battery_remaining
        return out
    finally:
        m.close()


def mav_params(port: str, match: str | None = None, baud: int = 115200, timeout_s: float = 60.0) -> dict[str, Any]:
    m = _mav(port, baud)
    try:
        if m.wait_heartbeat(timeout=5) is None:
            return {"ok": False, "error": "No MAVLink heartbeat: not an ArduPilot/PX4 board, or the port is busy."}
        m.mav.param_request_list_send(m.target_system, m.target_component)
        params: dict[str, float] = {}
        seen: set[int] = set()
        total = None
        deadline = time.monotonic() + max(5.0, min(timeout_s, 180.0))
        last_rx = time.monotonic()
        retried = False
        while time.monotonic() < deadline:
            msg = m.recv_match(type="PARAM_VALUE", blocking=True, timeout=1)
            if msg is not None:
                params[msg.param_id.rstrip("\x00")] = msg.param_value
                seen.add(msg.param_index)
                total = msg.param_count
                last_rx = time.monotonic()
                if total and len(seen) >= total:
                    break
            elif total and time.monotonic() - last_rx > 2:
                if retried:
                    break
                for idx in sorted(set(range(total)) - seen)[:200]:  # ask again for the gaps, by index
                    m.mav.param_request_read_send(m.target_system, m.target_component, b"", idx)
                retried, last_rx = True, time.monotonic()
        shown = params
        if match:
            needle = match.upper()
            shown = {k: v for k, v in params.items() if needle in k.upper()}
        return {"ok": True, "received": len(params), "total_on_board": total,
                "missing": (total - len(seen)) if total else None, "filter": match,
                "params": dict(sorted(shown.items()))}
    finally:
        m.close()


def mav_logs(port: str, baud: int = 115200) -> dict[str, Any]:
    m = _mav(port, baud)
    try:
        if m.wait_heartbeat(timeout=5) is None:
            return {"ok": False, "error": "No MAVLink heartbeat: not an ArduPilot/PX4 board, or the port is busy."}
        m.mav.log_request_list_send(m.target_system, m.target_component, 0, 0xFFFF)
        logs: dict[int, dict[str, Any]] = {}
        expected = None
        while True:
            msg = m.recv_match(type="LOG_ENTRY", blocking=True, timeout=3)
            if msg is None:
                break
            expected = msg.num_logs
            if msg.num_logs == 0:
                break
            logs[msg.id] = {"id": msg.id, "size_mb": round(msg.size / 1_048_576, 2),
                            "time_utc": (time.strftime("%Y-%m-%d %H:%M", time.gmtime(msg.time_utc))
                                         if msg.time_utc else None)}
            if len(logs) >= msg.num_logs:
                break
        m.mav.log_request_end_send(m.target_system, m.target_component)
        return {"ok": True, "count": len(logs), "expected": expected, "logs": [logs[k] for k in sorted(logs)],
                "note": "To download a log, use Mission Planner (DataFlash Logs tab) or QGroundControl (Log Download)."}
    finally:
        m.close()


# --------------------------------------------------------------------------- #
# Combined operations
# --------------------------------------------------------------------------- #


def identify(port: str, baud: int = 115200) -> dict[str, Any]:
    try:
        msp = msp_identify(port, baud)
        if msp:
            return {"ok": True, "port": port, **msp}
        mav = mav_identify(port, baud)
        if mav:
            return {"ok": True, "port": port, **mav}
    except Exception as exc:  # noqa: BLE001 - report, never crash the server
        return {"ok": False, "port": port, "error": _busy_hint(exc)}
    return {"ok": False, "port": port, "error": (
        "Nothing answered in MSP (Betaflight/INAV) or MAVLink (ArduPilot/PX4). It may be a different kind of "
        "board, in bootloader/DFU mode, or busy in another program.")}


def status(port: str, baud: int = 115200) -> dict[str, Any]:
    try:
        r = msp_status(port, baud)
        if r.get("ok"):
            return {"port": port, **r}
        mav = mav_identify(port, baud, listen_s=3)
        if mav:
            return {"ok": True, "port": port, **mav}
        return {"port": port, **r}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "port": port, "error": _busy_hint(exc)}


def _guard(fn: Any, *args: Any) -> dict[str, Any]:
    try:
        return fn(*args)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": _busy_hint(exc)}


# --------------------------------------------------------------------------- #
# MCP server
# --------------------------------------------------------------------------- #


def serve() -> None:
    import anyio
    from mcp.server.mcpserver import MCPServer
    from mcp.types import ToolAnnotations

    ro = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True)
    restart = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=True)
    write_ann = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True)
    writes = fc_write_enabled()
    instructions = (
        "Inspect drone flight controllers over USB. fc_list_ports finds boards (no port opened). fc_identify "
        "and fc_status read Betaflight/INAV (MSP) or ArduPilot/PX4 (MAVLink) without changing anything. "
        "fc_params and fc_logs read ArduPilot/PX4 parameters and the onboard log list (read-only; no parameter "
        "writes exist). fc_cli_read runs one read-only Betaflight/INAV CLI command (diff all = full settings "
        "backup). No tool can arm the craft or spin a motor. Always tell the user to take the propellers off first."
    )
    if writes:
        instructions += (
            " fc_cli_write changes a Betaflight/INAV config (set, feature, serial, aux, resource, led, vtx, "
            "defaults, ...); confirm with the user, props off, and pass save=true only when the values are right. "
            "It refuses motor tests and flashing. Never help defeat Remote ID, geofencing or other safety/legal features."
        )
    server = MCPServer(name="fc-inspector", version="1.1.0", instructions=instructions)

    @server.tool(annotations=ro)
    async def fc_list_ports() -> dict[str, Any]:
        """List serial ports and mark the ones that look like a drone flight controller (by USB ID).
        Opens nothing. Run this first to find the port."""
        return await anyio.to_thread.run_sync(list_ports)

    @server.tool(annotations=ro)
    async def fc_identify(port: str, baud: int = 115200) -> dict[str, Any]:
        """Identify the flight controller on a serial port: firmware (Betaflight, INAV, ArduPilot, PX4...),
        version, board/target, craft name, and for ArduPilot/PX4 the vehicle type, armed state and battery.
        Read-only. Args: port (e.g. "COM5", "/dev/ttyACM0", "/dev/cu.usbmodem1101"); baud (USB ignores it;
        default 115200)."""
        return await anyio.to_thread.run_sync(identify, port, baud)

    @server.tool(annotations=ro)
    async def fc_status(port: str, baud: int = 115200) -> dict[str, Any]:
        """Live status: battery voltage/current/mAh, RSSI, attitude (roll/pitch/heading), sensors found,
        loop time, armed hint. Read-only. Args: port (e.g. "COM5" or "/dev/ttyACM0")."""
        return await anyio.to_thread.run_sync(status, port, baud)

    @server.tool(annotations=ro)
    async def fc_params(port: str, match: str | None = None, timeout_s: float = 60.0) -> dict[str, Any]:
        """ArduPilot/PX4 only: read the parameters (all, or those whose name contains `match`, e.g. "BATT_"
        or "FENCE"). Read-only; never writes a parameter. A full read takes 10-60 s over USB."""
        return await anyio.to_thread.run_sync(lambda: _guard(mav_params, port, match, 115200, timeout_s))

    @server.tool(annotations=ro)
    async def fc_logs(port: str) -> dict[str, Any]:
        """ArduPilot/PX4 only: list the flight logs stored on the board (id, size, date). Read-only;
        download them with Mission Planner or QGroundControl."""
        return await anyio.to_thread.run_sync(lambda: _guard(mav_logs, port))

    @server.tool(annotations=restart)
    async def fc_cli_read(port: str, command: str = "diff all", read_seconds: float = 8.0) -> dict[str, Any]:
        """Betaflight/INAV only: run ONE read-only CLI command and return its text. Allowed: version, status,
        diff, diff all (complete settings backup), dump, dump all, tasks, resource, feature, serial, aux, map,
        mixer, vtxtable, help, get [setting]. Never saves or sets anything. Leaving the CLI restarts the board,
        so confirm with the user first (props off)."""
        return await anyio.to_thread.run_sync(lambda: _guard(cli_read, port, command, read_seconds))

    if writes:
        @server.tool(annotations=write_ann)
        async def fc_cli_write(port: str, commands: list[str], save: bool = False,
                               read_seconds: float = 6.0) -> dict[str, Any]:
            """Betaflight/INAV only: run one or more CONFIG-CHANGE CLI commands (set, feature, serial, aux,
            resource, led, vtx, defaults, ...). Writes to the board, so confirm with the user first and keep the
            PROPELLERS OFF. save=true persists to EEPROM (the board reboots); save=false (default) leaves the CLI
            without saving, so nothing sticks — use it for a dry run, then repeat with save=true. Motor tests, ESC
            programming and bootloader/flash commands are refused; use Betaflight/INAV Configurator for those.
            Never use this to defeat Remote ID, geofencing or other safety or legal features. Args: port (e.g.
            "COM5", "/dev/ttyACM0"); commands (list of CLI lines); save (default false); read_seconds (1-30)."""
            return await anyio.to_thread.run_sync(lambda: _guard(cli_write, port, commands, save, read_seconds))

    server.run()


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Drone flight-controller inspector (MCP server with no options).")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--list", action="store_true", help="print serial ports, marking flight-controller-like ones")
    mode.add_argument("--identify", metavar="PORT", help="identify the flight controller on PORT")
    args = ap.parse_args(argv)
    if not (args.list or args.identify):
        serve()
        return
    sys.stdout.reconfigure(encoding="utf-8")
    result = list_ports() if args.list else identify(args.identify)
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
