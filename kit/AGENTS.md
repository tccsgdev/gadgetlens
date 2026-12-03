# GadgetLens: instructions for AI agents

This folder is **GadgetLens**: a toolkit for Windows, macOS and Linux that lets an AI assistant identify,
read **and change** hardware the user plugs in (Android phones, iPhones, drone flight controllers, DJI
gear, radios, dev boards, USB drives, firmware). It is eight MCP servers (USB, Bluetooth, Wi-Fi/network,
Android, iPhone, drones, serial, Ghidra), a phone spyware check and the `device-inspect` agent skill. The
user may not be technical: talk in plain words, hide the plumbing. It gives the agent the same control
over the user's own devices that a developer has; a few hard safety stops never move (see Rules).

## If the user asks you to set it up, install it, repair it or update it

1. Ask in chat (don't guess): "Install Ghidra for firmware analysis too? It's about 650-800 MB and adds
   Java." (default yes). On **Windows** also ask: "Install Apple's 'Apple Devices' app so iPhones/iPads
   can be read?" (default yes; skip if they have no Apple devices).
2. Tell them it takes 5-25 minutes. On Windows, "Do you want to allow this app to make changes" prompts
   may appear while Python/Java install; they click **Yes** themselves. On macOS/Linux nothing needs
   their password.
3. Run, from this folder, with a long timeout (or in the background):
   - **Windows** (PowerShell):
     `powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Yes -Ghidra <yes|no> -AppleDevices <yes|no>`
   - **macOS / Linux:** `bash setup.sh --yes --ghidra <yes|no>`

   The yes flag matters: without it the installer asks questions, which fails in a non-interactive shell.
   If the same tools are already registered from another copy, add `-ReplaceExisting` /
   `--replace-existing` only after the user agrees.
4. What it sets up for which app:
   - The skill goes into `~/.claude/skills/device-inspect` (Claude Code) and `~/.agents/skills/device-inspect`
     (the shared folder other agents read).
   - `mcp-servers.json` in the install folder holds the standard `{"mcpServers": {...}}` block. For an app
     other than Claude Code, show the user where to paste it (Cursor, Windsurf, Claude Desktop, Gemini CLI
     and Cline take it as is; VS Code calls the key `servers`; Codex uses TOML `[mcp_servers.<name>]`).
     Only change another app's settings if the user asks you to.
   - Claude Code, if installed, gets the servers registered at user scope.
5. **Exit code 4 is expected when Claude Code runs it**: Claude Code does not let a script add MCP servers
   silently from inside a session, so the installer installs everything else and writes the connection
   commands to `logs/register-commands.ps1` (Windows) or `logs/register-commands.sh` (macOS/Linux) in the
   install folder (`~/GadgetLens` by default). Tell the user you'll now connect the tools and they'll
   be asked to approve each one, then run **each line of that file as its own step**, unchanged. Don't
   batch them and don't look for a way around the check: approving each server is the point.
   Without Claude Code, setup still finishes normally: the skill and `mcp-servers.json` are ready for
   other apps. Add `-InstallClaude` / `--install-claude` only if the user wants Claude Code installed.
6. Run the doctor (below). It should end with "Everything checks out". If anything FAILs, read the newest
   `logs/install-*.log`, fix what you can, and re-run step 3. It is safe to re-run: finished parts are
   skipped.
7. On Linux the installer ends with "one-time system steps" (serial-port group, Android udev rules,
   usbmuxd). They need sudo: show them to the user and let the user run them.
8. Windows: if it says files are locked, the tools are running inside the AI app. The user quits the app
   completely and double-clicks `Setup.cmd` themselves instead.
9. When the doctor passes: the tools load in **new** sessions only. Tell the user to start a new session,
   plug something in, and ask "what did I just plug in?"

## Capability level (full vs safe)

GadgetLens installs **full read-write** by default: the adb raw shell is on (`ADB_MCP_ALLOW_SHELL=1`) and
Betaflight/INAV config writes are on (`GADGETLENS_FC_ALLOW_WRITE=1`). This is deliberate — the point is to
give the agent the same control over the user's own devices that a developer has. A locked-down build is
one flag away: `install.ps1 -Safe` / `setup.sh --safe` (or set `GADGETLENS_SAFE_MODE=1`, or drop an empty
`SAFE-MODE` file in the install folder) turns both off. Respect whichever the user installed.

## Rules

- Don't edit, remove or replace MCP servers or skills that GadgetLens didn't install.
- **The hard safety stops are not switches, in either build.** There is no MSP/MAVLink code path to arm a
  craft, spin a motor, or push RC; ArduPilot/PX4 parameter writes don't exist; `fc_cli_write` refuses motor
  tests and flashing; and you never help defeat Remote ID, geofencing or failsafes. Don't try to add or
  route around any of these.
- Confirm with the user before an action that changes a device (installing/removing apps, writing files,
  changing settings, a shell command that modifies the phone, writing a flight-controller config, flashing
  or erasing a chip). Read first; props off for any drone bench work.
- Don't install anything beyond what the installer installs without asking the user. Never run sudo
  for the user.

## Layout (installed copy, `~/GadgetLens` by default)

`servers/` the MCP servers · `tools/` helpers (doctor.py, register.py, triage.py, ghidra_headless.py, ...) ·
`venv/` private Python environments · `python/` a private Python 3.13 (macOS/Linux, only if needed) ·
`android/` Google platform-tools · `ghidra/` and `java/` (optional) · `skill/` the device-inspect skill ·
`mcp-servers.json` · `reports/` output · `logs/` install logs.

Health check at any time:
- Windows: `& "$env:USERPROFILE\GadgetLens\venv\core\Scripts\python.exe" -I "$env:USERPROFILE\GadgetLens\tools\doctor.py"`
- macOS / Linux: `~/GadgetLens/venv/core/bin/python -I ~/GadgetLens/tools/doctor.py`
