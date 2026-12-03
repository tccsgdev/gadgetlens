#!/usr/bin/env python3
"""GadgetLens doctor: check every part of the install and say, in plain words, how to fix what's broken.

  %USERPROFILE%\\GadgetLens\\venv\\core\\Scripts\\python.exe -I %USERPROFILE%\\GadgetLens\\tools\\doctor.py
  ~/GadgetLens/venv/core/bin/python -I ~/GadgetLens/tools/doctor.py        (macOS / Linux)

What it checks
  * each MCP server starts the way Claude starts it and answers the MCP handshake;
    the read-only tools are exercised too (USB list, serial ports, flight-controller ports, iPhone list);
  * the unit tests pass;
  * adb, Ghidra and Java are where the servers expect them;
  * Claude Code has each server registered and reports it Connected, and the skill is installed.
It never talks to a phone or drone: no adb command that starts the adb server, no port is opened.
Exit code 0 = everything required passed.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kitconfig as kc  # noqa: E402

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
SETUP = "Setup.cmd" if kc.IS_WINDOWS else "setup.sh"
REPLACE = "-ReplaceExisting" if kc.IS_WINDOWS else "--replace-existing"
RESULTS: list[tuple[str, bool, str, str]] = []  # (check, ok, detail, fix)


def note(check: str, ok: bool, detail: str = "", fix: str = "") -> None:
    RESULTS.append((check, ok, detail, "" if ok else fix))


def _text(r: Any) -> str:
    return "\n".join(getattr(c, "text", "") for c in r.content if getattr(c, "type", "") == "text")


def _payload(r: Any) -> Any:
    sc = getattr(r, "structured_content", None)
    if sc is not None:
        return sc
    try:
        return json.loads(_text(r))
    except ValueError:
        return _text(r)


# Read-only tool calls that prove a server does real work, not just that it starts.
PROBES: dict[str, list[tuple[str, dict[str, Any]]]] = {
    "usb-inspector": [("lookup_usb_id", {"vid": "18d1", "pid": "4ee7"}), ("list_usb_devices", {})],
    "serial-inspector": [("serial_list_ports", {})],
    "fc-inspector": [("fc_list_ports", {})],
    "ios-inspector": [("ios_list_devices", {})],
    "bt-inspector": [("bt_status", {})],
    "net-inspector": [("wifi_status", {})],
}


async def check_server(name: str, spec: dict[str, Any], errlog: Any) -> tuple[bool, str]:
    from mcp import ClientSession, StdioServerParameters, stdio_client

    env = dict(os.environ)
    env.update(spec.get("env") or {})
    params = StdioServerParameters(command=spec["command"], args=list(spec.get("args") or []), env=env)
    t0 = time.perf_counter()
    async with stdio_client(params, errlog=errlog) as (read, write):
        async with ClientSession(read, write) as s:
            await asyncio.wait_for(s.initialize(), timeout=90)
            tools = (await asyncio.wait_for(s.list_tools(), timeout=60)).tools
            detail = f"{len(tools)} tools, started in {time.perf_counter() - t0:.1f}s"
            for tool, args in PROBES.get(name, []):
                r = await asyncio.wait_for(s.call_tool(tool, args), timeout=180)
                p = _payload(r)
                if r.is_error:
                    return False, f"{tool} failed: {_text(r)[:300]}"
                if tool == "lookup_usb_id" and not (isinstance(p, dict) and p.get("vendor") == "Google Inc."):
                    return False, f"lookup_usb_id gave {p!r:.200} (expected Google Inc.)"
                if tool == "list_usb_devices":
                    detail += f"; sees {p.get('count')} USB device(s)" if isinstance(p, dict) else ""
                if tool in ("serial_list_ports", "fc_list_ports") and isinstance(p, dict):
                    detail += f"; {p.get('count')} serial port(s)"
                if tool == "bt_status" and isinstance(p, dict):
                    detail += f"; {len(p.get('adapters') or [])} adapter(s), {len(p.get('paired') or [])} paired"
                if tool == "wifi_status" and isinstance(p, dict):
                    detail += "; on Wi-Fi" if p.get("connected") else "; not on Wi-Fi"
            return len(tools) > 0, detail


def check_servers(specs: dict[str, dict[str, Any]], only: list[str] | None) -> None:
    for name, spec in specs.items():
        if only and name not in only:
            continue
        with tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace") as errlog:
            try:
                ok, detail = asyncio.run(check_server(name, spec, errlog))
            except BaseException as exc:  # noqa: BLE001 - unwrap anyio groups into one readable line
                while isinstance(exc, BaseExceptionGroup) and exc.exceptions:
                    exc = exc.exceptions[0]
                errlog.seek(0)
                tail = errlog.read()[-400:].strip().replace("\n", " | ")
                ok, detail = False, f"{type(exc).__name__}: {exc}" + (f" | stderr: {tail}" if tail else "")
        note(f"server {name} answers", ok, detail, f"Re-run {SETUP}; it rebuilds missing pieces. Then run doctor again.")


def run(argv: list[str], timeout: int = 120) -> tuple[int, str]:
    try:
        cp = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace",
                            timeout=timeout, creationflags=_NO_WINDOW)
        return cp.returncode, (cp.stdout + cp.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, f"{type(exc).__name__}: {exc}"


def check_files(kit: Path, specs: dict[str, Any]) -> None:
    core = kc.venv_python("core", kit)
    for test in sorted((kit / "tests").glob("test_*.py")):
        code, out = run([str(core), "-I", str(test)])
        last = out.strip().splitlines()[-1] if out.strip() else ""
        note(f"unit tests: {test.stem}", code == 0, last, f"A file in the kit is damaged. Re-extract the zip and run {SETUP}.")
    adb = kc.adb_path(kit)
    code, out = run([str(adb), "version"]) if adb.is_file() else (1, "missing")
    note("Android tools (adb)", code == 0, out.splitlines()[0] if code == 0 else out[:200], f"Re-run {SETUP} (downloads Google's platform-tools).")
    mvt_ios = kc.venv_tool("mvt", "mvt-ios", kit)
    code, out = run([str(mvt_ios), "--disable-update-check", "--disable-indicator-update-check", "version"]) \
        if mvt_ios.is_file() else (1, "missing")
    ver = next((ln.split("Version:")[-1].strip() for ln in out.splitlines() if "Version:" in ln), "")
    note("Spyware checker (Amnesty MVT)", code == 0, f"MVT {ver}" if code == 0 else out[-200:], f"Re-run {SETUP}.")
    if "ghidra" in specs:
        ghidra = sorted((kit / "ghidra").glob("ghidra_*_PUBLIC"), reverse=True)
        note("Ghidra installed", bool(ghidra), ghidra[0].name if ghidra else "missing", f"Re-run {SETUP} and say Yes to Ghidra.")
        if ghidra:
            ext = ghidra[0] / "Ghidra" / "Extensions" / "GhidraMCP" / "lib" / "GhidraMCP.jar"
            note("GhidraMCP plugin installed", ext.is_file(), "", f"Re-run {SETUP}.")
        pinned = kit / "ghidra" / "java-home.txt"
        candidates = [Path(pinned.read_text(encoding="utf-8-sig").strip())] if pinned.is_file() else []
        if os.environ.get("JAVA_HOME"):
            candidates.append(Path(os.environ["JAVA_HOME"]))
        if kc.IS_WINDOWS:
            candidates += sorted(Path(os.environ.get("ProgramFiles", r"C:\Program Files"), "Eclipse Adoptium").glob("jdk-*"), reverse=True)
        else:
            candidates += sorted((kit / "java").glob("jdk-*/Contents/Home" if kc.IS_MAC else "jdk-*"), reverse=True)
        jdk = next((c for c in candidates if (c / "bin" / f"java{kc.EXE}").is_file()), None)
        note("Java (for Ghidra)", jdk is not None, str(jdk or "not found"), f"Re-run {SETUP} and say Yes to Ghidra; it installs Java.")


def check_claude(kit: Path, specs: dict[str, Any]) -> bool:
    """Check the Claude Code side. Returns False when Claude Code isn't installed: that is not a problem
    (other AI apps use mcp-servers.json), so only the skill is checked then."""
    claude = kc.find_claude()
    if claude is None:
        check_skill()
        return False
    note("Claude Code found", True, claude)
    registered = kc.user_mcp_servers()
    for name in specs:
        ok = name in registered and kc.is_ours(registered[name], kit)
        where = "" if ok else (f"points elsewhere: {registered[name].get('command')}" if name in registered else "not registered")
        note(f"registered in Claude: {name}", ok, where,
             f"Run {SETUP} again (add {REPLACE} if another copy of this tool is registered).")
    if claude:  # always true here; kept so the block reads on its own
        code, out = run([claude, "mcp", "list"], timeout=300)
        for name in specs:
            line = next((ln for ln in out.splitlines() if ln.startswith(f"{name}:")), "")
            ok = "Connected" in line and "Failed" not in line
            note(f"Claude connects to: {name}", ok, line.split(" - ")[-1].strip() if line else "not listed",
                 f"Open a NEW Claude session (tools load at session start). If it still fails, run {SETUP} again.")
    check_skill()
    return True


def check_skill() -> None:
    for root in kc.skill_roots():
        skill = root / kc.SKILL_NAME
        note("skill installed", (skill / "SKILL.md").is_file() and (skill / kc.MARKER).is_file(), str(skill),
             f"Run {SETUP} again.")


def iphone_driver_info() -> str:
    if kc.IS_MAC:
        return "built into macOS"
    if not kc.IS_WINDOWS:
        if Path("/var/run/usbmuxd").exists() or Path("/run/usbmuxd").exists():
            return "usbmuxd running"
        if shutil.which("usbmuxd"):
            return "usbmuxd installed (starts when an iPhone is plugged in)"
        return "usbmuxd not installed (only needed for iPhone/iPad: sudo apt install usbmuxd)"
    code, out = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                     "(Get-AppxPackage -Name '*AppleDevices*').Name; (Get-AppxPackage -Name '*iTunes*').Name;"
                     "(Get-Service -Name 'Apple Mobile Device Service' -ErrorAction SilentlyContinue).Status"], 60)
    found = [x for x in out.splitlines() if x.strip()]
    return ", ".join(found) if found else "not found (only needed for iPhone/iPad)"


def main() -> int:
    ap = argparse.ArgumentParser(description="Check a GadgetLens install.")
    ap.add_argument("--kit", type=Path, default=kc.KIT)
    ap.add_argument("--server", action="append", help="only check this server (repeatable)")
    ap.add_argument("--skip-claude", action="store_true", help="don't check Claude registration")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")

    specs = kc.server_specs(args.kit)
    note("Python environments built", "usb-inspector" in specs and "adb" in specs,
         ", ".join(sorted(specs)) or "none", f"Run {SETUP}.")
    check_servers(specs, args.server)
    has_claude = None  # None = not checked in this run
    if not args.server:
        check_files(args.kit, specs)
        if not args.skip_claude:
            has_claude = check_claude(args.kit, specs)
    info = {"GadgetLens version": kc.version(args.kit), "install folder": str(args.kit),
            "iPhone access": iphone_driver_info()}
    if has_claude is False:
        info["Claude Code"] = "not installed (fine with other AI apps: they use mcp-servers.json)"

    failed = [r for r in RESULTS if not r[1]]
    if args.json:
        print(json.dumps({"ok": not failed, "info": info,
                          "checks": [{"check": c, "ok": o, "detail": d, "fix": f} for c, o, d, f in RESULTS]}, indent=2))
    else:
        for k, v in info.items():
            print(f"{k}: {v}")
        print()
        for check, ok, detail, _ in RESULTS:
            print(f"  [{'PASS' if ok else 'FAIL'}] {check}" + (f"  ({detail})" if detail else ""))
        print()
        if failed:
            print(f"{len(failed)} problem(s). How to fix:")
            for fix in dict.fromkeys(f for _, _, _, f in failed if f):
                print(f"  - {fix}")
        elif args.skip_claude:
            print("Everything installed checks out (connection to Claude not checked in this run).")
        elif has_claude is False:
            print(f"Everything checks out. Add the servers in {args.kit / 'mcp-servers.json'} to your AI app's MCP "
                  "settings, start a NEW session, plug something in and ask: what did I just plug in?")
        else:
            print("Everything checks out. Open a NEW session in your AI app, plug something in and ask: "
                  "what did I just plug in?")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
