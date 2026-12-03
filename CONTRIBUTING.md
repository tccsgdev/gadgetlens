# Contributing to GadgetLens

Thanks for helping! Bug reports with real hardware are especially valuable: a lot of GadgetLens is only
unit-tested against synthetic data (see "Status" in the README).

## Reporting a problem

Open an issue with the **Bug report** template and paste the doctor output. Run the doctor with:

- Windows: `powershell -NoProfile -ExecutionPolicy Bypass -File "$env:USERPROFILE\GadgetLens\install.ps1" -Doctor`
- macOS / Linux: `bash ~/GadgetLens/setup.sh --doctor`

Please remove anything personal (device serial numbers, Wi-Fi names, MAC or IP addresses) before posting.
Security problems go through [SECURITY.md](SECURITY.md), not public issues.

## Ground rules for code

- **Capable, but identify first and keep the hard stops.** GadgetLens is full read-write by default
  (adb shell on, Betaflight/INAV config writes on), with a `--safe` build that turns those off. A tool
  that changes a device must be clearly named, honour the safe-mode flags (`ADB_MCP_ALLOW_SHELL`,
  `GADGETLENS_FC_ALLOW_WRITE`), and be covered in the skill's safety section. Some stops are **not**
  switches and must never be weakened or routed around: no MSP/MAVLink arming, motor spin or RC/parameter
  writes (there is no code path); `fc_cli_write` refuses motor tests and flashing; nothing helps defeat
  Remote ID or geofencing; scanning stays own-network-only.
- **Local only.** No telemetry, no analytics, no calls to services of our own. A new download must be
  pinned to a version and checked against a published hash in both installers.
- **No sudo** on macOS/Linux; print one-time system steps for the user instead.
- **Plain words.** Tool results are read by an AI and then explained to someone who may not be
  technical. Return structured JSON with short, human `notes`/`advice` fields.
- **Device-free tests.** Every parser gets a test in `kit/tests/` that runs without hardware (fixtures,
  synthetic frames). Tests are plain scripts: `python -I kit/tests/test_x.py` exits 0 when all pass.

## Adding a device family

1. Write `kit/servers/<name>_inspector.py` with the MCP SDK's `MCPServer`. Copy the structure of
   `bt_inspector.py`: tools with `ToolAnnotations(readOnlyHint=True)`, blocking work in
   `anyio.to_thread.run_sync`, and a command-line mode that prints JSON for scripts.
2. Add it to `server_specs` in `kit/tools/kitconfig.py` (that drives registration, `mcp-servers.json`
   and the doctor).
3. Pin new Python dependencies in the right `kit/requirements/*.txt` file and add their licences to
   `kit/THIRD-PARTY-NOTICES.md`.
4. Add a section and route-table rows to `kit/skill/device-inspect/SKILL.md`. Keep the description
   under 1024 characters. Use `<!-- if windows|macos|linux|unix -->` blocks for OS-specific text, each
   on its own line.
5. Add tests, bump nothing (maintainers bump the version), and open a pull request. CI installs the kit
   on Windows, macOS and Ubuntu and runs the doctor.

By contributing you agree that your contribution is licensed under the MIT licence.
