#!/usr/bin/env python3
"""ios-inspector: a read-only MCP server for iPhone/iPad over USB, wrapping pymobiledevice3.

It shells out to the pymobiledevice3 CLI installed in the kit's `venv\\ios` and exposes a
small, fixed set of read-only commands as MCP tools. There is deliberately NO install, remove,
reboot, restore, or backup-write tool — this server only reads.

Most tools beyond listing devices need the iPhone unlocked and "Trust This Computer" accepted,
and Apple's USB driver present (the Apple Devices app). When those aren't satisfied the tool
returns pymobiledevice3's own error text (e.g. "no device connected", a pairing error) rather
than failing — that message is the useful signal.

Usage:
  python -I ios_mcp.py                 MCP server on stdio (what Claude launches)
  python -I ios_mcp.py --list          print connected Apple devices as JSON
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
_BIN, _EXE = ("Scripts", ".exe") if os.name == "nt" else ("bin", "")
PMD3 = Path(os.environ.get("PMD3_PATH") or HERE.parent / "venv" / "ios" / _BIN / f"pymobiledevice3{_EXE}")
TIMEOUT_S = 40
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _run(group_args: list[str], udid: str | None = None) -> dict[str, Any]:
    """Run `pymobiledevice3 <group_args...>` read-only and return a structured result."""
    if not PMD3.is_file():
        return {"ok": False, "error": f"pymobiledevice3 not found at {PMD3}. Is the ios venv installed?"}
    argv = [str(PMD3), *group_args]
    if udid:
        argv += ["--udid", udid]
    env = dict(os.environ, NO_COLOR="1")
    try:
        cp = subprocess.run(
            argv, capture_output=True, text=True, timeout=TIMEOUT_S, env=env, creationflags=_NO_WINDOW
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"pymobiledevice3 timed out after {TIMEOUT_S}s (device unlocked and trusted?)"}
    except OSError as e:
        return {"ok": False, "error": f"could not start pymobiledevice3: {e}"}
    out = _ANSI.sub("", (cp.stdout or "")).strip()
    err = _ANSI.sub("", (cp.stderr or "")).strip()
    if cp.returncode != 0:
        # pymobiledevice3's stderr usually explains why (no device, not trusted, locked).
        return {"ok": False, "error": err or out or f"exit {cp.returncode}", "exit_code": cp.returncode}
    try:
        return {"ok": True, "data": json.loads(out)}
    except ValueError:
        return {"ok": True, "text": out}


def list_devices() -> dict[str, Any]:
    return _run(["usbmux", "list"])


def device_info(udid: str | None = None) -> dict[str, Any]:
    return _run(["lockdown", "info"], udid=udid)


def list_apps(udid: str | None = None) -> dict[str, Any]:
    return _run(["apps", "list"], udid=udid)


def list_crashes(udid: str | None = None) -> dict[str, Any]:
    return _run(["crash", "ls"], udid=udid)


def serve() -> None:
    from mcp.server.mcpserver import MCPServer
    from mcp.types import ToolAnnotations

    read_only = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True)
    server = MCPServer(
        name="ios-inspector",
        version="1.0.0",
        instructions=(
            "Read-only iPhone/iPad inspection over USB (wraps pymobiledevice3). Use ios_list_devices to "
            "see connected Apple devices (works as soon as the OS sees the device: Windows needs Apple's "
            "driver, Linux needs usbmuxd, macOS needs nothing). The "
            "other tools — ios_device_info, ios_list_apps, ios_list_crashes — need the device unlocked "
            "with 'Trust This Computer' accepted; if it isn't, they return pymobiledevice3's own message "
            "saying so. This server never installs, removes, reboots, or writes to the device."
        ),
    )

    @server.tool(annotations=read_only)
    async def ios_list_devices() -> dict[str, Any]:
        """List Apple devices connected over USB (UDID, name, connection). Works without unlocking,
        once Apple's USB driver sees the device. Returns [] when none are attached."""
        import anyio
        return await anyio.to_thread.run_sync(list_devices)

    @server.tool(annotations=read_only)
    async def ios_device_info(udid: str | None = None) -> dict[str, Any]:
        """Device details (model, iOS version, name, capacities). Needs the device unlocked and trusted.

        Args: udid: target a specific device when more than one is attached (optional)."""
        import anyio
        return await anyio.to_thread.run_sync(device_info, udid)

    @server.tool(annotations=read_only)
    async def ios_list_apps(udid: str | None = None) -> dict[str, Any]:
        """List installed apps. Needs the device unlocked and trusted.

        Args: udid: target a specific device when more than one is attached (optional)."""
        import anyio
        return await anyio.to_thread.run_sync(list_apps, udid)

    @server.tool(annotations=read_only)
    async def ios_list_crashes(udid: str | None = None) -> dict[str, Any]:
        """List crash-report files on the device. Needs the device unlocked and trusted.

        Args: udid: target a specific device when more than one is attached (optional)."""
        import anyio
        return await anyio.to_thread.run_sync(list_crashes, udid)

    server.run()


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Read-only iPhone/iPad inspector (MCP server with no options).")
    ap.add_argument("--list", action="store_true", help="print connected Apple devices as JSON")
    args = ap.parse_args(argv)
    if not args.list:
        serve()
        return
    sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps(list_devices(), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
