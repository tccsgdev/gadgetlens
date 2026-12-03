#!/usr/bin/env python3
"""Device-free tests for fc_inspector: MSP framing/parsing/decoding against byte-exact fakes, the
read-only guards (negative controls that MUST refuse), and MAVLink decoding of real pymavlink messages.

Run with the kit's core Python (no pytest needed):
  venv\\core\\Scripts\\python.exe -I tests\\test_fc_inspector.py      # exit 0 = all pass
"""

from __future__ import annotations

import os
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "servers"))
import fc_inspector as fc  # noqa: E402

PASS, FAIL = 0, 0


def check(name: str, cond: bool) -> None:
    global PASS, FAIL
    PASS, FAIL = (PASS + 1, FAIL) if cond else (PASS, FAIL + 1)
    print(f"  {'PASS' if cond else 'FAIL'}  {name}")


def reply(cmd: int, payload: bytes, direction: bytes = b">", corrupt: bool = False) -> bytes:
    chk = len(payload) ^ cmd
    for b in payload:
        chk ^= b
    if corrupt:
        chk ^= 0x55
    return b"$M" + direction + bytes([len(payload), cmd]) + payload + bytes([chk & 0xFF])


class FakeBetaflight:
    """Answers MSP requests the way a Betaflight 4.5 board does; records every byte written to it."""

    def __init__(self, answers: dict[int, bytes]):
        self.answers, self.written, self._out = answers, bytearray(), bytearray()

    def write(self, data: bytes) -> int:
        self.written += data
        frames, _ = _parse_requests(bytes(data))
        for cmd in frames:
            if cmd in self.answers:
                self._out += b"\x00noise" + reply(cmd, self.answers[cmd])  # line noise before each reply
        return len(data)

    def read(self, n: int) -> bytes:
        out, self._out = bytes(self._out[:n]), self._out[n:]
        return out


def _parse_requests(buf: bytes) -> tuple[list[int], bytes]:
    cmds, i = [], 0
    while (s := buf.find(b"$M<", i)) >= 0 and len(buf) >= s + 6:
        size, cmd = buf[s + 3], buf[s + 4]
        cmds.append(cmd)
        i = s + 6 + size
    return cmds, buf[i:]


print("MSP framing")
check("API_VERSION request is the exact MSP v1 bytes", fc.msp_frame(1) == b"$M<\x00\x01\x01")
check("BOARD_INFO request checksum", fc.msp_frame(4) == b"$M<\x00\x04\x04")
for bad, label in ((214, "MSP_SET_MOTOR"), (200, "MSP_SET_RAW_RC"), (250, "MSP_EEPROM_WRITE"), (68, "MSP_REBOOT")):
    try:
        fc.msp_frame(bad)
        refused = False
    except ValueError:
        refused = True
    check(f"refuses to build {label} ({bad})", refused)
check("no 'set' style ID (>=200) is on the read-only list", all(c < 200 for c in fc.READ_ONLY_MSP))

print("MSP parsing")
frames, rest = fc.msp_parse(b"garbage" + reply(2, b"BTFL") + reply(3, b"\x04\x05\x01")[:4])
check("finds a reply inside line noise", frames == [(2, b"BTFL", False)])
check("keeps a half-received reply for later", rest.startswith(b"$M>"))
frames, _ = fc.msp_parse(reply(2, b"BTFL", corrupt=True) + reply(3, b"\x04\x05\x01"))
check("drops a reply with a bad checksum (negative control)", frames == [(3, b"\x04\x05\x01", False)])
frames, _ = fc.msp_parse(reply(101, b"", direction=b"!"))
check("marks '$M!' error replies", frames == [(101, b"", True)])

print("MSP decoding")
check("FC_VARIANT BTFL -> Betaflight", fc.decode_msp(2, b"BTFL")["firmware"] == "Betaflight")
check("FC_VARIANT INAV -> INAV", fc.decode_msp(2, b"INAV")["firmware"] == "INAV")
check("FC_VERSION -> 4.5.1", fc.decode_msp(3, b"\x04\x05\x01")["firmware_version"] == "4.5.1")
board = b"S7X2" + struct.pack("<H", 0) + b"\x02\x37" + b"\x09STM32F7X2" + b"\x0dSPEEDYBEEF7V3" + b"\x04SPBE"
bi = fc.decode_msp(4, board)
check("BOARD_INFO board id / target / board / maker",
      (bi.get("board_id"), bi.get("target"), bi.get("board_name"), bi.get("manufacturer_id"))
      == ("S7X2", "STM32F7X2", "SPEEDYBEEF7V3", "SPBE"))
an = fc.decode_msp(110, bytes([168]) + struct.pack("<HHhH", 250, 512, 1234, 1682))
check("ANALOG volts (precise field wins) / mAh / amps",
      (an["battery_volts"], an["used_mah"], an["current_amps"]) == (16.82, 250, 12.34))
att = fc.decode_msp(108, struct.pack("<hhh", -125, 30, 270))
check("ATTITUDE roll/pitch/heading", (att["roll_deg"], att["pitch_deg"], att["heading_deg"]) == (-12.5, 3.0, 270))
stt = fc.decode_msp(101, struct.pack("<HHHI", 125, 0, 0b100011, 0x1))
check("STATUS sensors + armed hint", stt["sensors"] == ["accelerometer", "barometer", "gyro"] and stt["armed_hint"])
check("short payload falls back to hex, no crash", "raw_hex" in fc.decode_msp(3, b"\x04"))

print("MSP session against a fake Betaflight board")
fake = FakeBetaflight({1: b"\x00\x01\x2e", 2: b"BTFL", 3: b"\x04\x05\x01", 10: b"Freestyle5"})
got = fc.msp_session(fake, [1, 2, 3, 10], timeout_s=0.3)
check("collects every reply by ID", sorted(got) == [1, 2, 3, 10])
sent, _ = _parse_requests(bytes(fake.written))
check("only read-only IDs went over the wire", set(sent) <= fc.READ_ONLY_MSP and sent == [1, 2, 3, 10])
check("craft name decoded", fc.decode_msp(10, got[10][0])["craft_name"] == "Freestyle5")

print("CLI allow-list")
for ok_cmd in ("diff all", "DIFF   ALL", "version", "get gyro_lpf1_static_hz", "status", "get"):
    check(f"allows {ok_cmd!r}", fc.cli_command_allowed(ok_cmd) is not None)
for bad_cmd in ("save", "set motor_pwm_rate = 480", "motor 0 1500", "defaults", "bl", "dfu", "exit",
                "get x; save", "feature -AIRMODE", "serial 0 64 115200", "aux 0 0 0 1700 2100", "batch start"):
    check(f"refuses {bad_cmd!r} (negative control)", fc.cli_command_allowed(bad_cmd) is None)

print("CLI write guard (fc_cli_write)")
# The write path is a SEPARATE allow-list; the read-only one above is untouched by it.
for ok_cmd in ("set motor_pwm_rate = 480", "save", "defaults", "feature RX_SERIAL", "serial 0 64 115200 57600",
               "aux 0 0 0 1700 2100", "resource MOTOR 1 B01", "led 0 0,0::C:0", "vtx 0 0 0 1 5 1", "diff all"):
    check(f"write session allows {ok_cmd!r}", fc.cli_command_writable(ok_cmd) is not None)
for bad_cmd in ("motor 0 1500", "motor 3 2000", "escprog 0", "dfu", "bl", "msc", "reboot", "flash something"):
    check(f"write session refuses {bad_cmd!r} (negative control)", fc.cli_command_writable(bad_cmd) is None)
check("keeps the original case of a value (craft name)",
      fc.cli_command_writable("set name = MyQuad") == "set name = MyQuad")
# The gate: writes are off unless the install sets the env flag, and cli_write validates before any port open.
os.environ.pop("GADGETLENS_FC_ALLOW_WRITE", None)
check("writes disabled by default (no env)", fc.fc_write_enabled() is False)
disabled = fc.cli_write("COM_FAKE", ["set x = 1"])
check("cli_write refuses when disabled, touching no port", disabled["ok"] is False and "disabled" in disabled["error"])
os.environ["GADGETLENS_FC_ALLOW_WRITE"] = "1"
check("env flag enables writes", fc.fc_write_enabled() is True)
refused = fc.cli_write("COM_FAKE", ["set x = 1", "motor 0 1500"])
check("cli_write refuses a motor test even when enabled, before opening the port",
      refused["ok"] is False and "refused" in refused["error"].lower())
os.environ.pop("GADGETLENS_FC_ALLOW_WRITE", None)

print("MAVLink decoding (real pymavlink messages)")
try:
    from pymavlink.dialects.v20 import ardupilotmega as mav

    hb = mav.MAVLink_heartbeat_message(type=2, autopilot=3, base_mode=128 | 81, custom_mode=0, system_status=4,
                                       mavlink_version=3)
    d = fc.decode_heartbeat(hb)
    check("heartbeat: ArduPilot quadcopter, armed, active",
          (d["autopilot"], d["vehicle"], d["armed"], d["state"].split()[0]) == ("ArduPilot", "quadcopter", True, "active"))
    hb2 = mav.MAVLink_heartbeat_message(type=1, autopilot=12, base_mode=81, custom_mode=0, system_status=3,
                                        mavlink_version=3)
    d2 = fc.decode_heartbeat(hb2)
    check("heartbeat: PX4 plane, disarmed (negative control for armed)",
          (d2["autopilot"], d2["vehicle"], d2["armed"]) == ("PX4", "fixed-wing plane", False))
    # Round-trip through the real wire format to prove the message we decode is what a board sends.
    enc = mav.MAVLink(None, srcSystem=1, srcComponent=1)
    wire = hb.pack(enc)
    back = mav.MAVLink(None).parse_char(bytearray(wire))
    check("heartbeat survives pack -> parse", back is not None and fc.decode_heartbeat(back)["vehicle"] == "quadcopter")
    v = (4 << 24) | (5 << 16) | (7 << 8) | 255
    check("firmware version 4.5.7 official", fc.decode_fw_version(v) == {"firmware_version": "4.5.7",
                                                                         "firmware_type": "official release"})
except ImportError as exc:
    check(f"pymavlink importable ({exc})", False)

print("Port classification")
check("0483:5740 looks like Betaflight", "Betaflight" in (fc._looks_like("0483", "5740") or ""))
check("1209:5740 looks like ArduPilot", fc._looks_like("1209", "5740") == "ArduPilot")
check("26AC:any looks like PX4", "PX4" in (fc._looks_like("26ac", "0011") or ""))
check("a Pixel phone does not look like an FC (negative control)", fc._looks_like("18D1", "4EE7") is None)

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
