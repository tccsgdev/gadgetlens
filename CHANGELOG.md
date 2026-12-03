# Changelog

Bump `kit/VERSION`, add an entry here, run `build.py`, publish a GitHub release (see
[MAINTAINING.md](MAINTAINING.md)). Re-running setup from a newer zip upgrades an install in place.

## 1.4.0 (2026-12-02)

**Full read-write access.** GadgetLens now gives the agent the same control over the user's own devices
that a developer has, not just a read-only view — so it can fix the bug, change the setting or push the
build, not only report. Install `--safe` / `-Safe` for the old locked-down behaviour.

- **Android**: the adb raw shell is on by default (`ADB_MCP_ALLOW_SHELL=1`), so the agent can read an
  app's own data (`run-as <pkg>`, pull a SQLite DB) and run any `adb` command. The 89 named tools
  (install, push, tap, type, settings...) were already write-capable; this opens the last door, so
  reading Android app content no longer needs a workaround.
- **Drones**: new `fc_cli_write` tool for Betaflight/INAV — change tuning, modes, receiver, OSD and
  resources (`set`, `feature`, `serial`, `aux`, `resource`, `led`, `vtx`, `defaults`...), with a
  `save=false` dry run and `save=true` to persist. fc-inspector is now 1.1.0.
- **iPhone**: documented the full-backup path for app content (Messages, app data) and `pymobiledevice3`
  for changes; the ios-inspector tools themselves stay read-only, because iOS seals each app's data.
- **Safe build**: `install.ps1 -Safe` / `setup.sh --safe` (or `GADGETLENS_SAFE_MODE=1`, or an empty
  `SAFE-MODE` file in the install folder) turns the adb shell and flight-controller writes back off.
- **Hard safety stops hold in both builds**: no MSP/MAVLink arming, motor spin or RC/parameter writes
  (there is no code path for them), `fc_cli_write` refuses motor tests and flashing, and nothing helps
  defeat Remote ID, geofencing or failsafes. Serial and Bluetooth are unchanged (serial could already
  send; Bluetooth listens only); scanning stays own-network-only.
- Skill, README, AGENTS, CONTRIBUTING and SECURITY rewritten for the capable posture. New device-free
  tests for the flight-controller write guard (negative controls: motor/flash commands must refuse).

Writing to a real flight controller is still unproven on hardware (the write guard is tested device-free,
like the rest of fc-inspector).

## 1.3.0 (2026-12-02)

First public release, under a new name: **GadgetLens** (shared privately as "DeviceKit" up to 1.2.0;
older entries below use the new name).

- **Renamed** DeviceKit to GadgetLens. It installs to `~/GadgetLens` (`%USERPROFILE%\GadgetLens` on
  Windows) and the zip is `GadgetLens-<version>.zip`.
- **MIT licence** (`LICENSE`, also inside the zip). Third-party licences are unchanged and listed in
  `kit/THIRD-PARTY-NOTICES.md`.
- **One-line installers**: `get.ps1` (Windows) and `get.sh` (macOS/Linux) fetch the newest release, check
  its SHA-256 and run setup.
- **Windows setup no longer assumes Claude**: `-Yes` no longer installs Claude Code by itself (the new
  `-InstallClaude` switch does), and a PC without Claude Code now finishes as ready, with
  `mcp-servers.json` for other AI apps. macOS/Linux already behaved this way.
- Windows setup also accepts a 64-bit Python 3.13 that is already on PATH.
- **Doctor**: a computer without Claude Code is no longer reported as a problem (only the skill and
  `mcp-servers.json` apply then). With Claude Code installed, missing registrations still fail.
- Both installers state that Google's Android platform-tools come under Google's own licence.
- **CI** (GitHub Actions): builds the zip, then installs it and runs the doctor (unit tests included) on
  Windows, macOS and Ubuntu.
- Public README, CONTRIBUTING, SECURITY policy and issue templates.

## 1.2.0 (2026-12-01)

Beyond USB: Bluetooth, Wi-Fi and phone security, on all three systems.

- **New bt-inspector MCP server**: `bt_status` (adapter, paired devices; battery levels on macOS) and
  `bt_scan` (Bluetooth LE, listen-only via bleak 3.1.0): plain guesses at what each device is, maker,
  rough distance, and a **tracker check** for Apple Find My/AirTag, Samsung SmartTag, Tile, Google Find
  My Device and DULT trackers, flagging ones separated from their owner and ones that keep showing up
  across scans in a session ("is something following me?"), with calm safety advice.
- **New net-inspector MCP server**: `wifi_status` (signal, band, security notes), `wifi_nearby` (networks
  around, weak security, crowded channels), `lan_devices` ("what's on my Wi-Fi": neighbour table + mDNS/
  Bonjour + SSDP/UPnP + reverse DNS + MAC maker via netaddr; kinds such as router, printer, TV, camera,
  speaker, smart home, phone with private address) and `lan_device_detail` (open services and security
  notes for one device). Private, on-link addresses only; at most 512 addresses; virtual adapters skipped.
- **New phone spyware check** (`tools/spyware_check.py`): a quick read-only check for Android
  (Accessibility/notification access, device admin and owner, sideloaded and icon-less apps, patch age)
  and iPhone (profiles/MDM, enterprise-signed apps, jailbreak/TrollStore), every app matched against the
  public indicator lists; and a deep check with Amnesty's MVT 2026.11.2 on an Android bug report or an
  iPhone backup, raw data deleted afterwards. Consent rules from MVT's licence are built into the skill.
- Skill: new Bluetooth, Wi-Fi/network and spyware sections, routing rows, safety rules. Doctor probes the
  two new servers and MVT. Tests: 31 network, 35 Bluetooth, 29 spyware-check cases.

Not yet proven: BLE scanning on real radios (this PC has no Bluetooth adapter; decoding is tested on
synthetic advertisements), spyware checks on a real phone (parsers tested on captured-format samples;
MVT itself and the real indicator lists were exercised). Wi-Fi and network discovery were run live on
Windows.

## 1.1.0 (2026-11-30)

Universal: macOS and Linux, and any AI app, not just Claude Code on Windows. One zip for all three.

- **macOS and Linux installer**: `setup.sh` (Mac: double-click `Setup.command`). Uses your Python 3.13
  if you have one, otherwise fetches a private one with uv 0.13.7 (pinned SHA-256) into the GadgetLens
  folder. Then `tools/install_unix.py` does what install.ps1 does on Windows: private venvs, Google
  platform-tools (pinned SHA-1 per OS), optional Ghidra 12.2 + GhidraMCP + Temurin 25 JDK (pinned
  SHA-256 per OS/CPU, only if no Java 21+ is found), skill, registration, doctor. No sudo, ever; on
  Linux it ends by listing one-time system steps (dialout group, Android udev rules, usbmuxd,
  ModemManager) for the user to run.
- **usb-inspector 1.2**: Linux backend (sysfs: interfaces, bound drivers, and the `/dev/tty*`, disk +
  mount point, network and hidraw nodes each device created; flags serial ports this user can't open)
  and macOS backend (I/O Registry via `ioreg`: interfaces, drivers, `/dev/cu.*` ports, disks). Same
  output shape as on Windows.
- **Any AI agent**: the skill also installs into `~/.agents/skills` (the shared Agent Skills folder),
  `mcp-servers.json` holds the standard MCP config block for Cursor, VS Code, Codex, Gemini CLI, Claude
  Desktop and others, and `AGENTS.md` tells any agent how to run setup (CLAUDE.md imports it).
- **Skill is one template for every OS**: `<!-- if windows|macos|linux|unix -->` blocks and
  `{{PY}}`/`{{ADB}}`/`{{PMD3}}`/... placeholders are rendered at install, so each machine gets only its
  own commands. Agent-neutral wording.
- fc-inspector and serial-inspector take `/dev/ttyACM0` / `/dev/cu.usbmodem...` ports and explain Linux
  permission and ModemManager errors. New `tools/ghidra_headless.py` (cross-platform headless Ghidra).
- Requirements: `pywin32` only on Windows. `build.py` replaces the PowerShell packer: stores Unix exec
  bits, LF/CRLF per file type, and blocks `/Users/<name>` and `/home/<name>` paths as well.

Not yet proven: macOS on a real Mac (parser checked against a synthetic I/O Registry only), Linux with
real USB devices attached (Docker has no USB passthrough; sysfs parser checked against a fake tree).

## 1.0.0 (2026-11-26)

First shareable release, built from the original `device-mcp-setup` toolchain.

- **One-command install** (`Setup.cmd` -> `install.ps1`): Python 3.13 via winget, private venvs, Google
  platform-tools, optional Java + Ghidra 12.2 + GhidraMCP, optional Apple Devices, registration with
  Claude Code, skill install, then a doctor run. Every download checked against a pinned SHA-1/SHA-256.
  Idempotent; `-Doctor`, `-Uninstall`, `-Yes` for unattended runs (what Claude uses).
- **New: fc-inspector MCP server** for drone flight controllers: Betaflight/INAV/EmuFlight over MSP and
  ArduPilot/PX4 over MAVLink. `fc_list_ports`, `fc_identify`, `fc_status`, `fc_params`, `fc_logs`,
  `fc_cli_read` (allow-listed read-only CLI, e.g. `diff all` backups). No write path exists.
- **usb-inspector 1.1**: plain-language `hint` + `category` for drone and maker hardware usb.ids lacks
  (PX4/Pixhawk, CubePilot, Holybro, Espressif, ArduPilot, EdgeTX radios, DJI, Parrot, STM32 VCP/DFU),
  and a props-off note on drone devices.
- **doctor.py**: proves each server answers and its read-only tools work, runs the unit tests, checks
  adb/Ghidra/Java, Claude registration and Connected status, with plain-English fixes.
- **register.py**: registers via `claude mcp add <name> -e K=V -- <cmd>`, skips servers already registered
  identically, never replaces a server it didn't install unless told to, backs up (never deletes) a
  same-named skill. Inside a Claude session it registers nothing itself: Claude Code refuses silent MCP
  additions there, so it writes `logs\register-commands.ps1` and Claude runs each line visibly for the
  user to approve (installer exit code 4).
- Ghidra settings/cache are pinned into the kit folder via `launch.properties` (no inline comments:
  they would become part of the value).
- Fewer environments: usb/serial/ios-mcp/fc/esptool share one `core` venv (identical pins).
- Skill rewritten for any machine: `{{KIT}}` paths filled in at install, drone section, capability tour,
  repair steps; personal notes and device-specific numbers removed.
- Kit `CLAUDE.md` so the user can open the folder in Claude and say "set this up".

Not yet proven on real hardware: fc-inspector (checked against byte-exact fakes only), adb over Wi-Fi.
