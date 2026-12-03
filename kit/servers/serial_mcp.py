#!/usr/bin/env python3
"""serial-inspector: an MCP server for talking to serial / USB-UART devices (pyserial).

Covers the class of devices usb-inspector can only identify: dev boards and USB-serial dongles
(CH340, CP210x, FTDI, etc.). Listing ports is read-only. The query tool opens a port, can send a
line, and reads back for a short window — it can write to the device, so use it deliberately.

Connections are one-shot (open → optional write → read → close); nothing is held between calls,
which keeps the server simple and never leaves a port locked.

Usage:
  python -I serial_mcp.py              MCP server on stdio
  python -I serial_mcp.py --list       print serial ports as JSON
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Any

import serial
from serial.tools import list_ports


def list_serial_ports() -> dict[str, Any]:
    ports = []
    for p in list_ports.comports():
        ports.append({
            "port": p.device,
            "description": p.description,
            "manufacturer": p.manufacturer,
            "hwid": p.hwid,
            "vid": f"{p.vid:04x}" if p.vid is not None else None,
            "pid": f"{p.pid:04x}" if p.pid is not None else None,
            "serial_number": p.serial_number,
        })
    return {"ok": True, "count": len(ports), "ports": ports}


def query_serial(
    port: str,
    baudrate: int = 115200,
    send: str | None = None,
    read_seconds: float = 2.0,
    line_ending: str = "\n",
    as_hex: bool = False,
) -> dict[str, Any]:
    read_seconds = max(0.1, min(float(read_seconds), 30.0))  # keep the call bounded
    endings = {"\\n": "\n", "\\r": "\r", "\\r\\n": "\r\n", "": "", "\n": "\n", "\r": "\r", "\r\n": "\r\n"}
    eol = endings.get(line_ending, "\n")
    try:
        with serial.Serial(port, int(baudrate), timeout=0.2) as ser:
            ser.reset_input_buffer()
            if send is not None:
                ser.write((send + eol).encode("utf-8", "replace"))
                ser.flush()
            deadline = time.monotonic() + read_seconds
            chunks = bytearray()
            while time.monotonic() < deadline:
                data = ser.read(4096)
                if data:
                    chunks += data
                elif send is not None and chunks:
                    break  # got a reply and the line went quiet
            raw = bytes(chunks)
    except serial.SerialException as e:
        return {"ok": False, "error": f"serial error on {port}: {e}"}
    except (ValueError, OSError) as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}
    result: dict[str, Any] = {"ok": True, "port": port, "baudrate": int(baudrate), "bytes": len(raw)}
    if as_hex:
        result["hex"] = raw.hex()
    else:
        result["text"] = raw.decode("utf-8", "replace")
    return result


def serve() -> None:
    from mcp.server.mcpserver import MCPServer
    from mcp.types import ToolAnnotations

    ro = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True)
    rw = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=True)
    server = MCPServer(
        name="serial-inspector",
        version="1.0.0",
        instructions=(
            "Talk to serial / USB-UART devices (dev boards, CH340/CP210x/FTDI dongles). "
            "serial_list_ports is read-only and lists serial ports (COMx, /dev/tty*, /dev/cu.*) with their VID/PID. serial_query opens "
            "one port, optionally sends a line, and reads back for a few seconds — it can write to the "
            "device, so confirm intent. Connections are one-shot; nothing is kept open between calls."
        ),
    )

    @server.tool(annotations=ro)
    async def serial_list_ports() -> dict[str, Any]:
        """List serial ports on this computer (COMx on Windows, /dev/ttyACM*/ttyUSB* on Linux, /dev/cu.* on
        macOS) with description, hardware id, and VID/PID. Read-only."""
        import anyio
        return await anyio.to_thread.run_sync(list_serial_ports)

    @server.tool(annotations=rw)
    async def serial_query(
        port: str,
        baudrate: int = 115200,
        send: str | None = None,
        read_seconds: float = 2.0,
        line_ending: str = "\n",
        as_hex: bool = False,
    ) -> dict[str, Any]:
        """Open a serial port, optionally send a line, and read the response for a short window.

        Writes to the device when `send` is given, so use deliberately. Args: port (e.g. "COM5", "/dev/ttyUSB0" or "/dev/cu.usbserial-0001");
        baudrate (default 115200); send (text to write, or omit to only listen); read_seconds
        (0.1–30, default 2); line_ending ("\\n", "\\r", "\\r\\n", or "" for none); as_hex (return
        raw bytes as hex instead of decoded text)."""
        import anyio
        return await anyio.to_thread.run_sync(
            query_serial, port, baudrate, send, read_seconds, line_ending, as_hex
        )

    server.run()


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Serial/USB-UART inspector (MCP server with no options).")
    ap.add_argument("--list", action="store_true", help="print serial ports as JSON")
    args = ap.parse_args(argv)
    if not args.list:
        serve()
        return
    sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps(list_serial_ports(), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
