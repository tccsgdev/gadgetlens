#!/usr/bin/env python3
"""Connect GadgetLens to AI apps: install the device-inspect skill (for Claude Code in ~/.claude/skills
and for other agents in ~/.agents/skills), write mcp-servers.json (the standard MCP config block any
app accepts), and register the MCP servers with Claude Code (user scope) when it is installed.

  python -I tools/register.py                 register everything this install provides
  python -I tools/register.py --replace       also take over same-named servers that point elsewhere
  python -I tools/register.py --unregister    remove only what GadgetLens added

Exit codes: 0 done, 1 a registration failed, 3 Claude Code not found (skill and mcp-servers.json
are still written), 4 inside a Claude session: commands printed for Claude to run.

Rules it keeps:
  * Only touches servers named in kitconfig.server_specs(), and only replaces one that already
    points into this kit folder, unless --replace is given.
  * Uses the Claude Code CLI (`claude mcp add <name> -e K=V -- <command> <args>`), never edits
    Claude's config file directly.
  * Inside a Claude Code session (CLAUDECODE=1) it does NOT register anything itself. Claude Code
    wants every MCP server addition to be visible in the user's permission prompt, so it prints the
    exact commands instead (and saves them to logs\register-commands.ps1); Claude runs each one as
    its own step, so the user sees and approves every server. Exit code 4 means "commands printed".
  * The installed skill gets a marker file. A skill of the same name without the marker (someone
    else's) is renamed to a dated backup, never deleted.
Standard library only.
"""

from __future__ import annotations

import argparse
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kitconfig as kc  # noqa: E402

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
IN_CLAUDE_SESSION = os.environ.get("CLAUDECODE") == "1"


def add_args(name: str, spec: dict) -> list[str]:
    env = [x for k, v in (spec.get("env") or {}).items() for x in ("-e", f"{k}={v}")]
    return ["mcp", "add", "-s", "user", name, *env, "--", spec["command"], *spec.get("args", [])]


def remove_args(name: str) -> list[str]:
    return ["mcp", "remove", name, "-s", "user"]


def ps_quote(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def as_powershell(claude: str, args: list[str]) -> str:
    # Everything single-quoted (including '--', which PowerShell would otherwise treat specially).
    return "& " + " ".join(ps_quote(a) for a in [claude, *args])


def as_command_line(claude: str, args: list[str]) -> str:
    return as_powershell(claude, args) if kc.IS_WINDOWS else shlex.join([claude, *args])


# --------------------------------------------------------------------------- #
# The skill: one template, rendered for this OS and this install folder
# --------------------------------------------------------------------------- #

_OS_BLOCK = re.compile(r"^<!-- if ([a-z,]+) -->\n(.*?)^<!-- end -->\n", re.S | re.M)


def render_skill(text: str, kit: Path, os_name: str = kc.OS_NAME) -> str:
    """Fill in the template: keep only this OS's blocks, then paths in this OS's style.

    Blocks look like  <!-- if windows -->...<!-- end -->  (also macos, linux, unix = macos+linux).
    """
    def keep(m: re.Match) -> str:
        wanted = set(m.group(1).split(","))
        if "unix" in wanted:
            wanted |= {"macos", "linux"}
        return m.group(2) if os_name in wanted else ""

    text = _OS_BLOCK.sub(keep, text)
    win = os_name == "windows"
    places = {
        "PY": kc.venv_python("core", kit), "IOS_PY": kc.venv_python("ios", kit), "GHIDRA_PY": kc.venv_python("ghidra", kit),
        "PMD3": kc.venv_tool("ios", "pymobiledevice3", kit), "ESPTOOL": kc.venv_tool("core", "esptool", kit),
        "ADB": kc.adb_path(kit),
    }
    for key, path in places.items():
        text = text.replace("{{" + key + "}}", str(path))

    def path(m: re.Match) -> str:
        tail = m.group(1)
        return str(kit) + (tail.replace("/", "\\") if win else tail)

    text = re.sub(r"\{\{KIT\}\}([/\w.\-*<>]*)", path, text)
    labels = {"windows": "Windows", "macos": "macOS", "linux": "Linux"}
    return (text.replace("{{VERSION}}", kc.version(kit)).replace("{{OS}}", labels[os_name])
            .replace("{{SHELL}}", "PowerShell" if win else "Terminal"))


def run_claude(claude: str, args: list[str]) -> tuple[int, str]:
    try:
        cp = subprocess.run([claude, *args], capture_output=True, text=True, encoding="utf-8",
                            errors="replace", timeout=120, creationflags=_NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, f"{type(exc).__name__}: {exc}"
    return cp.returncode, (cp.stdout + cp.stderr).strip()


def install_skill(kit: Path) -> str:
    """Render the skill and install it for Claude Code and for other agents (~/.agents/skills)."""
    src = kit / "skill" / kc.SKILL_NAME / "SKILL.md"
    text = render_skill(src.read_text(encoding="utf-8"), kit)
    lines = []
    for root in kc.skill_roots():
        dest_dir = root / kc.SKILL_NAME
        note = ""
        if dest_dir.exists() and not (dest_dir / kc.MARKER).exists():
            backup = dest_dir.with_name(f"{kc.SKILL_NAME}.backup-{time.strftime('%Y%m%d-%H%M%S')}")
            dest_dir.rename(backup)
            note = f" (an existing skill with the same name was kept as {backup.name})"
        dest_dir.mkdir(parents=True, exist_ok=True)
        (dest_dir / "SKILL.md").write_text(text, encoding="utf-8", newline="\n")
        (dest_dir / kc.MARKER).write_text(f"{kc.version(kit)}\n{kit}\n", encoding="utf-8")
        lines.append(f"skill installed: {dest_dir}{note}")
    return "\n  ".join(lines)


def remove_skill() -> str:
    lines = []
    for root in kc.skill_roots():
        dest_dir = root / kc.SKILL_NAME
        if (dest_dir / kc.MARKER).exists():
            shutil.rmtree(dest_dir)
            lines.append(f"skill removed: {dest_dir}")
    return "\n  ".join(lines) or "skill: nothing of ours to remove"


def main() -> int:
    ap = argparse.ArgumentParser(description="Register GadgetLens with Claude Code.")
    ap.add_argument("--kit", type=Path, default=kc.KIT)
    ap.add_argument("--claude", help="path to the claude CLI (default: auto-detect)")
    ap.add_argument("--replace", action="store_true", help="replace same-named servers that point elsewhere")
    ap.add_argument("--unregister", action="store_true", help="remove what GadgetLens added")
    ap.add_argument("--find-claude", action="store_true", help="print the detected claude CLI and exit")
    args = ap.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")

    claude = args.claude or kc.find_claude()
    if args.find_claude:
        print(claude or "")
        return 0 if claude else 1

    # Skill + a standard MCP config file come first: they serve every AI app, not just Claude Code.
    print("  " + (remove_skill() if args.unregister else install_skill(args.kit)))
    if not args.unregister:
        print(f"  MCP config for other AI apps: {kc.write_mcp_json(args.kit)}")
    if not claude:
        setup = "Setup.cmd" if kc.IS_WINDOWS else "setup.sh"
        print(f"Claude Code was not found on this computer. To use GadgetLens with Claude, install it from "
              f"https://claude.ai/download, sign in once, then run {setup} again. Other AI apps: add the servers "
              f"in mcp-servers.json to the app's MCP settings.")
        return 3
    print(f"claude CLI : {claude}")
    print(f"config     : {kc.claude_json()}")

    existing = kc.user_mcp_servers()
    specs = kc.server_specs(args.kit)

    # Plan the exact CLI calls first; then either run them (outside Claude) or hand them to Claude.
    plan: list[tuple[str, list[str]]] = []  # (label, claude args)
    if args.unregister:
        for name in sorted(n for n, s in existing.items() if kc.is_ours(s, args.kit)):
            plan.append((f"removed: {name}", remove_args(name)))
    else:
        for name, spec in specs.items():
            cur = existing.get(name)
            if isinstance(cur, dict) and (cur.get("command") == spec["command"]
                                          and list(cur.get("args") or []) == spec["args"]
                                          and (cur.get("env") or {}) == (spec.get("env") or {})):
                print(f"  already registered: {name}")
                continue
            if cur is not None:
                if not (kc.is_ours(cur, args.kit) or args.replace):
                    where = cur.get("command") if isinstance(cur, dict) else cur
                    print(f"  skipped: {name} - already registered to {where}. Re-run with -ReplaceExisting to "
                          "switch it to GadgetLens.")
                    continue
                plan.append((f"unregistered old copy: {name}", remove_args(name)))
            plan.append((f"registered: {name}", add_args(name, spec)))
        # Ours but no longer provided (e.g. Ghidra skipped on a re-run): remove so nothing points at a missing venv.
        for name, spec in existing.items():
            if name not in specs and kc.is_ours(spec, args.kit):
                plan.append((f"removed (no longer installed): {name}", remove_args(name)))

    if IN_CLAUDE_SESSION and plan:
        lines = [as_command_line(claude, a) for _, a in plan]
        out_file = args.kit / "logs" / ("register-commands.ps1" if kc.IS_WINDOWS else "register-commands.sh")
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        shell = "PowerShell" if kc.IS_WINDOWS else "shell"
        print(f"\n  Running inside Claude: Claude Code wants each tool connection approved by you, so it won't let")
        print(f"  this script add them silently. Claude: run each command below as its own {shell} step")
        print(f"  (the user approves each), then run the doctor. Saved to {out_file}")
        for line in lines:
            print(f"    {line}")
        return 4

    failures = 0
    for label, a in plan:
        code, out = run_claude(claude, a)
        print(f"  {label if code == 0 else 'FAILED: ' + label}" + ("" if code == 0 else f" - {out}"))
        failures += code != 0
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
