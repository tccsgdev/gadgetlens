#!/usr/bin/env python3
"""Run GhidraMCP headless on a binary - no Ghidra window, no clicks (macOS, Linux and Windows).

Ghidra loads in-process via PyGhidra, imports and analyzes the file, and serves its tools over a
local HTTP MCP endpoint that any MCP client can connect to:  http://127.0.0.1:<port>/mcp
Leave it running while you work; Ctrl+C stops it and releases the file.

  ~/GadgetLens/venv/ghidra/bin/python -I ~/GadgetLens/tools/ghidra_headless.py /path/to/firmware.bin
      [--port 8765] [--project ~/work/gh-proj] [--no-analyze]

Without --project the analysis goes into a throwaway project that is discarded at the end.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parent.parent
EXE = ".exe" if os.name == "nt" else ""


def find_jdk() -> Path | None:
    pinned = KIT / "ghidra" / "java-home.txt"
    candidates = [Path(pinned.read_text(encoding="utf-8-sig").strip())] if pinned.is_file() else []
    if os.environ.get("JAVA_HOME"):
        candidates.append(Path(os.environ["JAVA_HOME"]))
    candidates += sorted((KIT / "java").glob("jdk-*/Contents/Home" if sys.platform == "darwin" else "jdk-*"), reverse=True)
    return next((c for c in candidates if (c / "bin" / f"java{EXE}").is_file()), None)


def main() -> int:
    ap = argparse.ArgumentParser(description="Serve GhidraMCP headless for one binary.")
    ap.add_argument("binary", type=Path)
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--project", type=Path, help="keep the analysis in this project folder (default: throwaway)")
    ap.add_argument("--no-analyze", action="store_true")
    args = ap.parse_args()

    setup = "Setup.cmd" if os.name == "nt" else "setup.sh"
    if not args.binary.is_file():
        print(f"Binary not found: {args.binary}")
        return 2
    ghidra = next(iter(sorted((KIT / "ghidra").glob("ghidra_*_PUBLIC"), reverse=True)), None)
    if not ghidra:
        print(f"Ghidra is not installed in {KIT / 'ghidra'}. Run {setup} again and say yes to Ghidra.")
        return 2
    jdk = find_jdk()
    if not jdk:
        print(f"No Java (JDK) found. Run {setup} again and say yes to Ghidra; it installs Java too.")
        return 2
    py = KIT / "venv" / "ghidra" / ("Scripts" if os.name == "nt" else "bin") / f"python{EXE}"
    if not py.is_file():
        print(f"Ghidra bridge environment missing: {py} (run {setup} again)")
        return 2

    env = dict(os.environ, JAVA_HOME=str(jdk), GHIDRA_INSTALL_DIR=str(ghidra))
    env["PATH"] = str(jdk / "bin") + os.pathsep + env.get("PATH", "")
    cmd = [str(py), "-I", "-m", "ghidra_mcp", "--headless", "--binary", str(args.binary.resolve()),
           "--ghidra-install-dir", str(ghidra), "--transport", "streamable-http",
           "--mcp-host", "127.0.0.1", "--mcp-port", str(args.port)]
    cmd += ["--project", str(args.project)] if args.project else ["--discard"]
    if args.no_analyze:
        cmd.append("--no-analyze")
    print(f"Analyzing : {args.binary}")
    print(f"Ghidra    : {ghidra}  (JDK: {jdk})")
    print(f"MCP URL   : http://127.0.0.1:{args.port}/mcp   <- add this in your MCP client")
    print("Analysis runs as the server starts; tools answer 'still loading' until it finishes.")
    print("Ctrl+C to stop. The server only listens on this computer (127.0.0.1).\n", flush=True)
    if os.name == "nt":
        import subprocess
        return subprocess.call(cmd, env=env)
    os.execve(cmd[0], cmd, env)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
