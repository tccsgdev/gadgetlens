"""Shared facts about a GadgetLens install: where things live, which MCP servers it provides,
and where Claude Code keeps its config. register.py, doctor.py and the installers import this,
so the server list is defined in exactly one place. Works on Windows, macOS and Linux.

Standard library only: it runs from any Python, before or after the venvs exist.
"""

from __future__ import annotations

import glob
import json
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Any

KIT = Path(__file__).resolve().parent.parent
SKILL_NAME = "device-inspect"
MARKER = ".gadgetlens"  # dropped next to the installed skill so we only ever replace our own copy
IS_WINDOWS = os.name == "nt"
IS_MAC = sys.platform == "darwin"
OS_NAME = "windows" if IS_WINDOWS else ("macos" if IS_MAC else "linux")
EXE = ".exe" if IS_WINDOWS else ""
BIN = "Scripts" if IS_WINDOWS else "bin"


def version(kit: Path = KIT) -> str:
    try:
        return (kit / "VERSION").read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown"


def venv_python(name: str, kit: Path = KIT) -> Path:
    return kit / "venv" / name / BIN / f"python{EXE}"


def venv_tool(venv: str, tool: str, kit: Path = KIT) -> Path:
    """A console script inside a venv, e.g. venv_tool('ios', 'pymobiledevice3')."""
    return kit / "venv" / venv / BIN / f"{tool}{EXE}"


def adb_path(kit: Path = KIT) -> Path:
    return kit / "android" / "platform-tools" / f"adb{EXE}"


SAFE_MARKER = "SAFE-MODE"  # drop an empty file by this name in the kit folder to install the locked-down build


def safe_mode(kit: Path = KIT) -> bool:
    """True when GadgetLens should register the read-only / no-shell build.

    Full read-write access is the default: GadgetLens is meant to hand an AI agent the same control over
    the user's own devices that a developer has (adb shell, flashing a serial board, writing a
    Betaflight/INAV config). Turn that off either per server (set the env flag below to "0" in
    mcp-servers.json or the registered command) or globally: set GADGETLENS_SAFE_MODE=1, or drop an empty
    file named SAFE-MODE in the install folder. The hard safety stops (no motor spin, no arming, no
    ArduPilot/PX4 parameter writes, never help defeat Remote ID) hold in both modes and are not switches.
    """
    if os.environ.get("GADGETLENS_SAFE_MODE", "").strip() in ("1", "true", "yes"):
        return True
    return (kit / SAFE_MARKER).exists()


def server_specs(kit: Path = KIT) -> dict[str, dict[str, Any]]:
    """Every MCP server this install provides, as stdio specs (command, args, env).

    A server is listed only if its venv exists, so a no-Ghidra install never registers Ghidra.
    The same specs work in any MCP client (Claude Code, Claude Desktop, Cursor, VS Code, ...).
    """
    core = venv_python("core", kit)
    write = "0" if safe_mode(kit) else "1"  # the capability flags the install was built with
    specs: dict[str, dict[str, Any]] = {}
    if core.is_file():
        for name, script in (("usb-inspector", "usb_inspector.py"), ("serial-inspector", "serial_mcp.py"),
                             ("fc-inspector", "fc_inspector.py"), ("bt-inspector", "bt_inspector.py"),
                             ("net-inspector", "net_inspector.py")):
            specs[name] = {"command": str(core), "args": ["-I", str(kit / "servers" / script)]}
        # fc-inspector can write a Betaflight/INAV config when this is on; arming, motor tests and
        # ArduPilot/PX4 parameter writes stay impossible regardless (see fc_inspector.py).
        specs["fc-inspector"]["env"] = {"GADGETLENS_FC_ALLOW_WRITE": write}
        if venv_python("ios", kit).is_file():
            specs["ios-inspector"] = {
                "command": str(core),
                "args": ["-I", str(kit / "servers" / "ios_mcp.py")],
                "env": {"PMD3_PATH": str(venv_tool("ios", "pymobiledevice3", kit))},
            }
    if venv_python("adb", kit).is_file():
        specs["adb"] = {
            "command": str(venv_python("adb", kit)),
            "args": ["-I", "-m", "adb_mcp.server"],
            # ALLOW_SHELL=1 gives the agent a full adb shell (read app databases, change anything on the
            # user's own phone), matching what Android Studio does. Set to "0" for read/scoped-only.
            "env": {"ADB_PATH": str(adb_path(kit)), "ADB_MCP_ALLOW_SHELL": "0" if safe_mode(kit) else "1"},
        }
    if venv_python("ghidra", kit).is_file():
        specs["ghidra"] = {
            "command": str(venv_python("ghidra", kit)),
            "args": ["-I", "-m", "ghidra_mcp", "--ghidra-server", "http://127.0.0.1:8080/"],
        }
    return specs


def write_mcp_json(kit: Path = KIT) -> Path:
    """Write <kit>/mcp-servers.json: the standard {"mcpServers": {...}} block other AI apps accept."""
    servers = {}
    for name, spec in server_specs(kit).items():
        entry: dict[str, Any] = {"command": spec["command"], "args": spec.get("args", [])}
        if spec.get("env"):
            entry["env"] = spec["env"]
        servers[name] = entry
    out = kit / "mcp-servers.json"
    out.write_text(json.dumps({"mcpServers": servers}, indent=2) + "\n", encoding="utf-8")
    return out


# --------------------------------------------------------------------------- #
# Skill folders: Claude Code's own, plus the cross-agent one
# --------------------------------------------------------------------------- #


def skill_roots() -> list[Path]:
    """Where the skill gets installed.

    ~/.claude/skills is Claude Code's; ~/.agents/skills is the shared folder of the Agent Skills
    standard that other agents (Codex, Gemini CLI, Copilot, Cursor...) read.
    """
    roots = [claude_config_root() / "skills"]
    if not os.environ.get("CLAUDE_CONFIG_DIR"):  # test runs stay inside their sandbox folder
        roots.append(Path.home() / ".agents" / "skills")
    return roots


# --------------------------------------------------------------------------- #
# Claude Code: config locations and the CLI
# --------------------------------------------------------------------------- #


def claude_config_root() -> Path:
    """The folder holding Claude Code's user settings (skills live under it)."""
    env = os.environ.get("CLAUDE_CONFIG_DIR")
    return Path(env) if env else Path.home() / ".claude"


def claude_json() -> Path:
    """The file holding user-scope MCP servers. With CLAUDE_CONFIG_DIR set it moves inside that folder."""
    env = os.environ.get("CLAUDE_CONFIG_DIR")
    return Path(env) / ".claude.json" if env else Path.home() / ".claude.json"


def user_mcp_servers() -> dict[str, Any]:
    try:
        data = json.loads(claude_json().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    servers = data.get("mcpServers")
    return servers if isinstance(servers, dict) else {}


def _version_key(path: str) -> tuple:
    nums = re.findall(r"(\d+)\.(\d+)\.(\d+)", path)
    return tuple(int(x) for x in nums[-1]) if nums else (0, 0, 0)


def find_claude() -> str | None:
    """Locate a Claude Code CLI. The desktop app bundles one; a standalone install puts one on PATH.

    Any of them writes the same user config, so the newest found wins.
    """
    home = Path.home()
    if IS_WINDOWS:
        local, roaming = os.environ.get("LOCALAPPDATA", ""), os.environ.get("APPDATA", "")
        patterns = [
            os.path.join(roaming, "Claude", "claude-code", "**", "claude.exe"),                      # desktop app
            os.path.join(local, "Claude-Data", "*", "claude-code", "**", "claude.exe"),              # Microsoft Store app
            os.path.join(local, "Packages", "*Claude*", "LocalCache", "**", "claude-code", "**", "claude.exe"),
            os.path.join(local, "AnthropicClaude", "**", "claude.exe"),
        ]
        fallbacks = [home / ".local" / "bin" / "claude.exe"]
    else:
        patterns = [str(home / "Library" / "Application Support" / "Claude" / "claude-code" / "**" / "claude")] if IS_MAC else []
        fallbacks = [home / ".local" / "bin" / "claude", home / ".claude" / "local" / "claude",
                     Path("/opt/homebrew/bin/claude"), Path("/usr/local/bin/claude")]
    found: list[str] = []
    for pat in patterns:
        found += [p for p in glob.glob(pat, recursive=True) if os.path.isfile(p)]
    if found:
        return max(found, key=_version_key)
    for candidate in (shutil.which("claude"), *map(str, fallbacks)):
        if candidate and os.path.isfile(candidate):
            return candidate
    return None


def _norm(path: str) -> str:
    p = path.replace("\\\\", "\\")
    return p.lower() if IS_WINDOWS else p


def is_ours(spec: Any, kit: Path = KIT) -> bool:
    """True if a registered server points into this kit folder (so we may replace it)."""
    if not isinstance(spec, dict):
        return False
    blob = _norm(json.dumps(spec))
    root = _norm(str(kit)).rstrip("\\/")
    sep = "\\" if IS_WINDOWS else "/"
    return root + sep in blob  # trailing separator so GadgetLens-old never matches GadgetLens
