#!/usr/bin/env python3
"""Prove GhidraMCP headless mode works end to end — no Ghidra window, no clicks.

Launches the ghidra_mcp bridge in --headless mode (PyGhidra loads Ghidra in-process),
imports and analyzes a binary, then calls real MCP tools and prints the results. A
successful run also proves the version-patched (12.2) GhidraMCP extension loads at runtime.

Run with the kit's Ghidra venv (JAVA_HOME must point at a JDK; the installer sets it):
  & "$HOME\\GadgetLens\\venv\\ghidra\\Scripts\\python.exe" -I "$HOME\\GadgetLens\\tools\\headless_smoketest.py" [binary]
"""

from __future__ import annotations

import asyncio
import glob
import json
import os
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_FOUND = sorted(glob.glob(os.path.join(KIT, "ghidra", "ghidra_*_PUBLIC")), reverse=True)
BINARY = sys.argv[1] if len(sys.argv) > 1 else (
    os.path.join(os.environ["SystemRoot"], "System32", "whoami.exe") if os.name == "nt" else "/bin/ls")
GHIDRA = os.environ.get("GHIDRA_INSTALL_DIR") or (_FOUND[0] if _FOUND else os.path.join(KIT, "ghidra", "ghidra_12.2_PUBLIC"))


def text_of(result) -> str:
    return "\n".join(getattr(c, "text", "") for c in result.content if getattr(c, "type", "") == "text")


def payload(result):
    sc = getattr(result, "structuredContent", None)
    if sc is not None:
        return sc
    try:
        return json.loads(text_of(result))
    except ValueError:
        return text_of(result)


async def call_when_ready(session, tool, args, tries=40, delay=5.0):
    """Headless analysis runs while MCP is already serving; retry until it's loaded."""
    last = ""
    for _ in range(tries):
        r = await session.call_tool(tool, args)
        body = text_of(r)
        if not r.isError:
            return r
        last = body
        if any(k in body for k in ("LOADING", "still being loaded", "analyz", "Retry shortly", "HEADLESS")):
            await asyncio.sleep(delay)
            continue
        return r  # a real error, not "still loading"
    raise TimeoutError(f"program never finished loading: {last[:300]}")


async def main() -> int:
    env = dict(os.environ)
    env["GHIDRA_INSTALL_DIR"] = GHIDRA
    params = StdioServerParameters(
        command=sys.executable,
        args=["-I", "-m", "ghidra_mcp", "--headless", "--binary", BINARY,
              "--ghidra-install-dir", GHIDRA, "--discard"],
        env=env,
    )
    print(f"binary : {BINARY}")
    print(f"ghidra : {GHIDRA}")
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await asyncio.wait_for(session.initialize(), timeout=120)
            tools = (await session.list_tools()).tools
            print(f"handshake OK: {len(tools)} tools")
            info = payload(await call_when_ready(session, "get_program_info", {}))
            print("get_program_info ->")
            print("  " + json.dumps(info, indent=2)[:700].replace("\n", "\n  "))
            fns = payload(await call_when_ready(session, "list_functions", {}))
            items = fns.get("items") if isinstance(fns, dict) else (fns if isinstance(fns, list) else [])
            names = [f.get("name") for f in items[:5] if isinstance(f, dict)]
            print(f"list_functions -> {len(items)} functions; first few: {', '.join(names)}")
    print("HEADLESS SMOKE TEST PASSED")
    return 0


if __name__ == "__main__":
    code = 1
    try:
        code = asyncio.run(main())
    except Exception as exc:  # unwrap anyio groups for a readable message
        while getattr(exc, "exceptions", None):
            exc = exc.exceptions[0]
        print(f"HEADLESS SMOKE TEST FAILED: {type(exc).__name__}: {exc}")
    sys.exit(code)
