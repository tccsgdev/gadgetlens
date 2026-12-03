# GadgetLens

**Give your AI agent hands-on access to the hardware around you.**

Plug in a phone, a drone, a dev board or a USB stick and ask *"what did I just plug in?"* — then *"pull
the crash logs"*, *"install this build"*, *"change the tuning"*. GadgetLens gives Claude, Cursor, VS Code,
Codex, Gemini CLI or any other MCP-capable agent **eight local tool servers and one agent skill** for USB,
Bluetooth, Wi-Fi and the local network, Android, iPhone, drone flight controllers, serial boards and
firmware (Ghidra), plus a **known-spyware check** for your own phone. It reads **and** changes your own
devices — a full adb shell, file and app installs, Betaflight/INAV config writes, serial and firmware —
with a one-flag read-only mode when you want it. One installer for Windows, macOS and Linux.

[![CI](https://github.com/tccsgdev/gadgetlens/actions/workflows/ci.yml/badge.svg)](https://github.com/tccsgdev/gadgetlens/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

- **Local and private.** Everything runs on your computer. No telemetry, no account, no cloud service of
  its own.
- **Full access, with an off-switch.** By default the agent can change your own devices — a full adb shell,
  app/file installs, Betaflight/INAV config writes, serial and firmware. Install with `-Safe` / `--safe`
  for a read-only, no-shell build. A few hard safety stops hold in **both** modes: no software arming or
  motor spin on a flight controller, no ArduPilot/PX4 parameter writes, no flashing from the write tool,
  and it never helps defeat drone Remote ID or geofencing. Bluetooth only listens; network checks stay on
  your own network.
- **Plain-English answers.** The `device-inspect` skill teaches your agent which tool to use for which
  device and how to explain the results to someone who isn't technical.
- **Pinned installs.** Downloaded tools (Android platform-tools, uv/Python, Java, Ghidra) are pinned and
  checked against their published SHA-256 (Google's: SHA-1), and Python packages are pinned to exact
  versions. Python lives in private environments inside `~/GadgetLens`. Nothing on macOS or Linux needs
  sudo.

## Install

**Windows** (PowerShell):

```powershell
irm https://raw.githubusercontent.com/tccsgdev/gadgetlens/main/get.ps1 | iex
```

**macOS / Linux**:

```bash
curl -fsSL https://raw.githubusercontent.com/tccsgdev/gadgetlens/main/get.sh | bash
```

Both fetch the newest release zip, check its SHA-256, and run setup, which asks a couple of questions
(Ghidra yes or no; on Windows, Apple's iPhone driver yes or no). It takes 5 to 25 minutes and
everything lands in `~/GadgetLens` (`%USERPROFILE%\GadgetLens` on Windows).

Unattended, or with options:

```bash
curl -fsSL https://raw.githubusercontent.com/tccsgdev/gadgetlens/main/get.sh | bash -s -- --yes --ghidra no
```

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/tccsgdev/gadgetlens/main/get.ps1))) -Yes -Ghidra no -AppleDevices no
```

Options: Ghidra yes/no, Apple Devices yes/no (Windows), `-Safe` / `--safe` for a read-only, no-shell
build (full read-write is the default), `-InstallClaude` / `--install-claude` to install Claude Code's
CLI too, `-ReplaceExisting` / `--replace-existing` to take over tool names that another copy already
registered.

Prefer to read before you run? Download `GadgetLens-<version>.zip` from
[Releases](https://github.com/tccsgdev/gadgetlens/releases), compare its SHA-256 with the one in
the release notes, unzip it, and run `Setup.cmd` (Windows), `Setup.command` (macOS) or `bash setup.sh`
(Linux). Or open the unzipped folder in your AI app and say *"set this up for me"*: `AGENTS.md`
tells it how.

Health check at any time, and removal (swap in `-Uninstall` / `--uninstall`):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "$env:USERPROFILE\GadgetLens\install.ps1" -Doctor
```

```bash
bash ~/GadgetLens/setup.sh --doctor
```

## Connect your AI app

- **Claude Code**: setup registers the servers for you. When setup runs *inside* a Claude Code session,
  Claude adds each server as its own step, so you approve every one.
- **Everything else**: setup writes `~/GadgetLens/mcp-servers.json`, a standard `{"mcpServers": {...}}`
  block. Cursor, Windsurf, Claude Desktop, Gemini CLI and Cline take it as is. VS Code calls the key
  `servers`, and Codex wants TOML `[mcp_servers.<name>]` tables.
- **The skill** is installed to `~/.agents/skills/device-inspect` (the shared Agent Skills folder) and
  `~/.claude/skills/device-inspect`.

Start a **new** chat or session afterwards: tools load when one starts.

## Things to ask

| Ask | What happens |
|---|---|
| "What did I just plug in?" | USB inventory: maker, model, driver status, what the device exposes (ADB, MTP, serial, DFU, storage...) |
| "Why isn't my phone showing up?" | Checks the cable mode, driver, USB debugging and trust prompts, step by step |
| "Grab the last crash from my Android app" / "screenshot my phone" | adb: logcat, crash and ANR traces, screenshots, app info |
| "Install this build and reproduce the bug" | adb: install the APK, drive the UI (tap/type), read the logcat/crash, repeat |
| "Read my app's local database" | A full adb shell: `run-as <pkg>`, pull the SQLite DB, inspect its rows |
| "What iPhone is this? Any crash logs?" | Model, iOS version, installed apps, crash reports (read-only) |
| "Which port is my ESP32 on? Show me its boot output" | Serial port discovery, then a one-shot read |
| "What are my drone's failsafe and PID settings?" | Betaflight / INAV / ArduPilot / PX4 identification, status, parameters and logs (read-only) |
| "Set my Betaflight RC rate to 0.8 and save" | `fc_cli_write`: dry-run the `set`, read it back, then persist (props off) |
| "Is a tracker following me?" | Bluetooth LE scan that flags AirTag/Find My, SmartTag, Tile, Google Find My Device and DULT trackers separated from their owner |
| "What's on my Wi-Fi? Is it secure?" | Neighbour table, mDNS/Bonjour, SSDP/UPnP and MAC makers, plus open services and security notes |
| "Check my phone for spyware" | Quick read-only check, then optionally a deep check with Amnesty's MVT against published indicators |
| "Open this firmware in Ghidra and find the update URL" | Ghidra plus GhidraMCP: functions, strings, decompiled code |

## What's inside

| MCP server | Tools | Notes |
|---|---|---|
| `usb-inspector` | `list_usb_devices`, `describe_usb_device`, `lookup_usb_id` | Windows PnP, Linux sysfs, macOS I/O Registry; offline `usb.ids` names |
| `bt-inspector` | `bt_status`, `bt_scan` | listen-only BLE via bleak; tracker detection |
| `net-inspector` | `wifi_status`, `wifi_nearby`, `lan_devices`, `lan_device_detail` | private, on-link addresses only; at most 512 hosts |
| `adb` | 89 Android tools ([FlashZ/adb-mcp](https://github.com/FlashZ/adb-mcp), pinned) | full read-write incl. `run_shell` (`ADB_MCP_ALLOW_SHELL=1`; off in `--safe`) |
| `ios-inspector` | `ios_list_devices`, `ios_device_info`, `ios_list_apps`, `ios_list_crashes` | read-only; app content via a full backup, changes via `pymobiledevice3` |
| `fc-inspector` | `fc_list_ports`, `fc_identify`, `fc_status`, `fc_params`, `fc_logs`, `fc_cli_read`, `fc_cli_write` | MSP/MAVLink read; Betaflight/INAV config writes (no arming, no motor spin, no param writes, no flashing) |
| `serial-inspector` | `serial_list_ports`, `serial_query` | one-shot reads; `serial_query` can send a line, so the skill asks first |
| `ghidra` | [GhidraMCP](https://github.com/LaurieWired/GhidraMCP) | optional (Ghidra 12.2 plus Java, about 650 to 800 MB) |

Plus `tools/spyware_check.py` (Amnesty MVT), `tools/doctor.py`, `tools/triage.py` and
`tools/ghidra_headless.py`.

## For developers

- **Scriptable without an AI.** Every server also has a command-line mode that prints JSON, e.g.
  `~/GadgetLens/venv/core/bin/python -I ~/GadgetLens/servers/usb_inspector.py --list`, or
  `net_inspector.py --lan`, `bt_inspector.py --scan 10`, `fc_inspector.py --identify COM5`. That's handy
  in CI device labs and test rigs.
- **Typical uses**: on-device debugging for Android and iOS apps; embedded and ESP32 work (find the port,
  read the boot log, dump firmware for Ghidra); BLE product development (see exactly what your device
  advertises); IoT and LAN discovery; drone parameter audits; QA device-lab triage; self-audits of your
  own phone and network.
- **Extend it.** A new device family is one Python file using the MCP SDK's `MCPServer` plus a section
  in `kit/skill/device-inspect/SKILL.md`. See [CONTRIBUTING.md](CONTRIBUTING.md).
- **Tests are device-free.** `kit/tests/` runs on any machine (synthetic sysfs, I/O Registry, BLE
  adverts and MSP/MAVLink frames). CI builds the zip, then installs it and runs the doctor on Windows,
  macOS and Ubuntu.

## Responsible use

- Use it on **your own** devices and networks, or ones you have the owner's permission to examine **and
  change**. The write/shell tools give an agent real control — point them only where you're allowed to.
- The agent confirms before any change (installing or removing apps, writing files or settings, a shell
  command that modifies the phone, writing a flight-controller config, flashing). Read first.
- Hard safety stops hold even in the full build: no software arming or motor spin and no ArduPilot/PX4
  parameter writes on a flight controller, the config-write tool refuses motor tests and flashing, and the
  tools never help defeat Remote ID, geofencing or failsafes. Props off for any drone bench work. Install
  with `--safe` / `-Safe` for a read-only, no-shell build.
- The spyware check needs the phone owner's **informed, uncoerced consent**. That is a condition of
  Amnesty's MVT licence, and the skill asks for it first. It finds **known** spyware and stalkerware
  indicators; a clean result is **not proof** a phone is clean. If you are in danger, contact a local
  support service before changing anything on the phone: removing stalkerware can alert whoever
  installed it.
- The tracker check is a helper, not a guarantee. If you believe you are being tracked, contact the
  police.
- GadgetLens never asks for or handles phone passwords or backup passwords; you type those into the
  device or tool yourself.

## Status

Proven so far: full install plus doctor and unit tests on Windows, macOS and Ubuntu (GitHub-hosted
machines, on every change), by hand on Windows 11 and Ubuntu 24.04 (including Claude Code
connecting to every server and Ghidra analysing a binary headless), live Wi-Fi and LAN discovery on
Windows, and the MVT install with its indicator download. Not yet proven on real hardware: device
access on a physical Mac, Bluetooth on a real radio (unit-tested on synthetic adverts), the spyware
check on a real phone, and the flight-controller tools on a real drone.
[Reports](https://github.com/tccsgdev/gadgetlens/issues/new/choose) are very welcome.

## License

[MIT](LICENSE) for GadgetLens itself. It downloads third-party components under their own licences:
Google's Android platform-tools (Android SDK licence; installing them means you accept it),
pymobiledevice3 (GPL-3.0, run as a separate program), Amnesty's MVT (MVT License 1.1, see the consent
rule above), Ghidra (Apache-2.0), Eclipse Temurin (GPL-2.0 with Classpath Exception) and others. The
full list is in [kit/THIRD-PARTY-NOTICES.md](kit/THIRD-PARTY-NOTICES.md).

GadgetLens is an independent project, not affiliated with or endorsed by Apple, Google, Samsung, Tile,
DJI, Betaflight, ArduPilot, PX4, Amnesty International, the NSA or Anthropic. Product names are used
only to say what works with what.
