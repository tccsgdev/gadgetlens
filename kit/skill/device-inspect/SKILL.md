---
name: device-inspect
description: >-
  Identify and inspect hardware and wireless devices around this computer (Windows, macOS or Linux)
  and route to the right tool. Use when the user plugs something in or asks about a device: phone,
  iPhone/iPad, drone, flight controller, radio, DJI gear, USB drive, Arduino/ESP32 board, dongle; for
  "what is this", "what did I just plug in", "is my phone/drone detected", "what's on this serial
  port", "connect my phone over Wi-Fi", Betaflight/ArduPilot backups and params, pulling info, logs,
  files or screenshots off an Android or iPhone, or reverse-engineering firmware with Ghidra. Also for
  Bluetooth ("what's around me", "is an AirTag following me", paired devices), the network
  ("what's on my Wi-Fi", "who's on my network", "is my Wi-Fi secure") and phone security ("is my
  phone hacked", "check for spyware or stalkerware"). Starts with the read-only usb-, bt- or
  net-inspector tools. Also when the owner asks what their phone reveals about them, what GadgetLens
  can do, or the tools fail (run the GadgetLens doctor).
---

# Device inspect & triage (GadgetLens {{VERSION}}, {{OS}})

This computer has GadgetLens installed at `{{KIT}}`: a toolchain for inspecting **and changing** hardware
the user owns. The job of this skill is to **identify first, then route to the right tool**, and to carry
the commands and gotchas so you don't rediscover them each time. Commands below are for {{SHELL}} on {{OS}}.

Only ever point these tools at hardware the user owns or has permission to inspect and change. Read before
you write, and confirm before anything that changes a device.

## Report in plain language (important)

The user may not be technical. Whenever you say what a device is or what you found:

- **Say what it is and what you can do with it, in everyday words.** Turn identifiers into meaning.
  Not "exposes ADB, VID 18D1 PID 4EE7"; instead "it's a Google Android phone with USB debugging on, so I
  can pull its photos, screenshots and logs."
- **Hide the plumbing** (VID/PID, dumpsys, logcat, MTP, MSP, MAVLink, port settings) unless they ask.
- **End with "what I can do next"**: one or two concrete options, and ask before anything that changes
  the device. Offer the technical detail only if they want it.

## If the user asks "what can you do?"

Give a short tour in plain words, for example:
- "Plug anything into USB and ask *what is this?* I'll tell you what it is, what it can do, and — on your
  own devices — change it for you."
- Android phones: battery health, storage, installed apps, screenshots, copying photos/files, crash logs,
  **and** installing/removing apps, tapping and typing on the screen, changing settings, and a full shell
  to read app data and run any command. Works over Wi-Fi too.
- iPhones/iPads: model, iOS version, battery health, storage, apps, crash reports, and "what does my
  phone say about me". App content (Messages, app data) comes from a full backup, with your OK.
- Drones: identify flight controllers and firmware, live battery and sensor check, back up Betaflight/INAV
  settings **and change them** (tuning, modes, receiver, OSD), read ArduPilot/PX4 parameters and logs.
- Dev boards (Arduino, ESP32): find the port, read what the board prints, send commands, dump/flash firmware.
- USB drives and SD cards: find, read and write them.
- Firmware files: open and explain them with Ghidra.
- Bluetooth: what's around you (earbuds, watches, sensors, phones) and whether an AirTag or other
  tracker seems to be following you; your paired devices.
- Wi-Fi: every device on your network (TVs, printers, cameras, unknown guests), how good your Wi-Fi
  signal and security are, and which devices have risky services open.
- Phone security: check your own Android or iPhone for known spyware and stalkerware.

## The MCP servers

`usb-inspector`, `bt-inspector`, `net-inspector`, `adb`, `ios-inspector`, `fc-inspector`,
`serial-inspector` and `ghidra` (only if it was installed). In Claude Code they are registered at user
scope and show up as `mcp__usb-inspector__*`,
`mcp__adb__*` and so on; other AI apps load them from `{{KIT}}/mcp-servers.json`. Tools load when a
session starts. If they're missing, tell the user to open a **new** session; if still missing, run the
doctor (see "When something doesn't work").

## Step 1: Always identify before acting

Call the **usb-inspector** tools first. They are read-only (they only read the operating system's
device list):

- `list_usb_devices`: everything plugged in now: vendor and product, the name the device reports,
  driver and status, **what it exposes** ("Android ADB", "MTP/PTP", "Mass storage", "HID", "Serial
  port", "DFU"...) and, on macOS/Linux, the port or disk it created (`/dev/ttyACM0`, `disk /dev/sdb`),
  plus a plain-language **`hint`** for drone and maker gear (flight controllers, DJI, radios, ESP32
  boards). Read `notes`: they flag missing drivers or permissions and remind about propellers.
- `describe_usb_device <id-or-VID:PID>`: the full property dump for one device.
- `lookup_usb_id <VID[:PID]>`: translate an ID offline, with nothing plugged in.

Decide the route from what the device *exposes*, its vendor and its `hint`, not from its name alone.
Tell the user, in plain words, what it is before you do anything else.

## Step 2: Route by device type

| What identify shows | Route to | Section |
|---|---|---|
| Android phone/tablet; ADB, or MTP from an Android maker; fastboot | `adb` MCP (USB **or Wi-Fi**) | Android |
| Apple device (vendor `05ac`) | `ios-inspector` MCP | iPhone / iPad |
| `category: drone` hint, or a flight-controller serial port | `fc-inspector` MCP | Drones |
| DJI (`2ca3`) | depends on what it exposes | Drones > DJI |
| Dev board / USB-UART (CH340, CP210x, FTDI, Arduino, ESP32); a serial port | `serial-inspector` MCP | Serial / dev boards |
| USB flash drive, SD card, external disk (mass storage) | file tools | USB drives |
| Firmware image, or a binary to reverse-engineer | Ghidra | Firmware / binaries |
| Plain HID, webcam, or a dongle with nothing to pull | usb-inspector's description is enough | - |
| A Bluetooth question: what's around, a tracker, paired devices | `bt-inspector` MCP | Bluetooth |
| A Wi-Fi or home-network question | `net-inspector` MCP | Wi-Fi and the local network |
| "Is my phone hacked?", spyware, stalkerware | `spyware_check.py` (+ adb / ios-inspector) | Phone spyware check |

Wireless questions don't need anything plugged in: go straight to those sections.

Helper scripts live in `{{KIT}}/tools`. Run `.py` helpers with `{{PY}} -I`.

### Android

Use the **adb** MCP tools: `get_devices`, `get_device_properties`, `get_battery`, `list_packages`,
`logcat_*`, `capture_screen`, `pull`/`push`, the input/UI tools, and so on.

- The raw shell tool (`run_shell`) is **on** in the full-access build (`ADB_MCP_ALLOW_SHELL=1`, the
  default); it runs any `adb shell` command, so it's how you read an app's own data (e.g. `run-as
  <pkg> ls /data/data/<pkg>`, or a SQLite DB on a debuggable app) and do anything a developer can from a
  shell. Reach for the ~90 named tools first — they're clearer and safer — and drop to `run_shell` when a
  task needs it. On a locked-down (`--safe`) install it's off; then use the named tools only. Everything
  here is the user's own phone: say what a shell command will do before running one that changes the device.
- **Unauthorized** in `get_devices`: the user unlocks the phone and taps "Allow" on the USB debugging
  prompt. **No ADB interface at all** in usb-inspector: USB debugging is off. Walk them through
  Settings > About phone > tap "Build number" 7 times > Developer options > USB debugging.
<!-- if windows -->
- **Nothing listed** while usb-inspector says the **ADB interface has no driver (code 28)**: the user
  installs the maker's USB driver (Google USB Driver for Pixel, Samsung USB Driver for Galaxy) and
  replugs.
<!-- end -->
<!-- if linux -->
- **"no permissions"** in `get_devices`: Linux needs udev rules for Android. The user runs (it needs
  their password) `sudo apt install android-sdk-platform-tools-common` (Debian/Ubuntu; Fedora:
  `sudo dnf install android-tools`; Arch: `sudo pacman -S android-udev`), then replugs.
<!-- end -->
- Tools that change the phone (`uninstall`, `install_apk`, `push`, `write_file`, `delete_file`,
  `reboot`, `clear_app_data`, the `set_*` toggles): confirm with the user first.

#### Android over Wi-Fi (no cable)

The adb MCP supports it: `get_devices` lists a network phone with `is_usb: false` and a serial like
`192.168.1.50:5555`; it has `connect`/`disconnect`; every tool takes a `serial`. Pairing and `tcpip`
need adb itself:

<!-- if windows -->
- **Android 11+ (no cable).** Phone: Settings > Developer options > **Wireless debugging** > ON > "Pair
  device with pairing code" (shows a 6-digit code + IP:port). Then
  `{{KIT}}/tools/adb-wifi.ps1 -Pair <ip:pairingPort> -Code <6 digits>`, then connect to the **different**
  "IP address & Port" on the Wireless debugging screen (`adb-wifi.ps1 -Connect <ip:port>` or the MCP's
  `connect`).
- **Older Android (one cable first).** Plug in, accept the prompt, `adb-wifi.ps1 -Tcpip`, unplug,
  `adb-wifi.ps1 -Connect <phone-ip>:5555`.
- `adb-wifi.ps1 -Status` / `-Disconnect`. The helper and the MCP share one adb server.
<!-- end -->
<!-- if unix -->
- **Android 11+ (no cable).** Phone: Settings > Developer options > **Wireless debugging** > ON > "Pair
  device with pairing code" (shows a 6-digit code + IP:port). Then `{{ADB}} pair <ip:pairingPort>
  <6 digits>`, then connect to the **different** "IP address & Port" on the Wireless debugging screen
  (`{{ADB}} connect <ip:port>` or the MCP's `connect`).
- **Older Android (one cable first).** Plug in, accept the prompt, `{{ADB}} tcpip 5555`, unplug,
  `{{ADB}} connect <phone-ip>:5555`.
- `{{ADB}} devices -l` / `{{ADB}} disconnect`. The commands and the MCP share one adb server.
<!-- end -->

### iPhone / iPad

Use the **ios-inspector** MCP tools, all read-only: `ios_list_devices` (an empty list = nothing attached,
which is healthy), `ios_device_info` (model, iOS version, carrier, Find My/passcode flags; it includes
phone number/IMEI/serials, so summarize and never echo them), `ios_list_apps`, `ios_list_crashes`.

Read-only `pymobiledevice3` commands that fill the gaps (`{{PMD3}} --no-color ...`):
`diagnostics battery single` (CycleCount, NominalChargeCapacity vs DesignCapacity), `lockdown get
com.apple.disk_usage` (**AmountDataAvailable** is the truly free space; TotalDataAvailable also counts
purgeable cache), `apps list -t User --calculate-sizes` (per-app storage), `profile list`,
`companion list`, `processes ps`, `springboard state get`, `syslog live` (wrap in a timeout),
`afc ls -r /DCIM`, and `crash pull <dir>` (never `--erase`, never `crash clear`).

`pcap --process <Name>` scopes a capture to one app: use `-c N` (not a killed timeout, which loses the
output) and treat an empty capture as unproven until a control (`pcap -c 30`) shows packets. To name an
app's servers: `{{IOS_PY}} -I {{KIT}}/tools/pcap_servers.py <app.pcapng> [dns.pcapng]`.

<!-- if windows -->
Gotchas: `ios_list_apps` output is large (~2 MB) and can land in a tool-results file with a >260-char
path: copy it somewhere short before Python opens it, and print with `PYTHONIOENCODING=utf-8`
(`apps list --calculate-sizes` output is cp1252). In Git Bash, prefix device paths with
`MSYS_NO_PATHCONV=1`.

Windows needs Apple's USB driver to see an iPhone. If one doesn't appear, the user installs **Apple
Devices** from the Microsoft Store (re-running Setup.cmd offers it), unlocks the phone and taps **Trust**.
<!-- end -->
<!-- if macos -->
macOS talks to iPhones natively: if one doesn't appear, the user unlocks it and taps **Trust**.
<!-- end -->
<!-- if linux -->
Linux reaches iPhones through the **usbmuxd** service. If `ios_list_devices` is empty while usb-inspector
sees an Apple device, the user installs it (`sudo apt install usbmuxd`; Fedora `sudo dnf install
usbmuxd`; Arch `sudo pacman -S usbmuxd`), replugs, unlocks the phone and taps **Trust**.
<!-- end -->
usb-inspector still names the model either way. The ios-inspector tools stay read-only — iOS seals each
app's data, so there's no live per-app content read. **To read app content (Messages, WhatsApp, app
databases, call history, notes)** you take a full backup with the owner's OK and read that: see the
`backup2` note in the owner-profile section. If backup encryption is on, the owner types that password
into the device themselves — never ask for or handle it. Installing/removing apps or other changes go
through `pymobiledevice3` (e.g. `apps install`); do those only when the user asks, and tell them what will
change first.

### "What does my phone say about me" (owner profile, iPhone)

When the phone's owner asks what it reveals about them, or to be surprised, or to "go deeper", build an
owner profile. The consent is the owner asking about themselves on their own phone. If the phone isn't
theirs, or they want a profile of someone else, don't.

**1. Collect, in one read-only pass (about 45 s):**

```
{{IOS_PY}} -I {{KIT}}/tools/ios_profile.py [--app <bundle id>] > <scratch folder>/profile.json
```

It collects: setup history (first setup and iOS version, last erase, last iCloud backup); security
(passcode, Find My, profiles, paired watches); battery and true free space; per app: storage, which apps
it can detect, which apps watch it, location-push and Wi-Fi-name powers, background modes, HTTPS rule
switched off; crash, memory-pressure and low-battery history; and a Photos analysis: rhythm by hour and
weekday, apps saving into Photos, camera devices (reveals other phones and smart glasses), home city,
regular places vs trips with dates, face groups, pets, Photos' AI labels and recent Photos searches.
`--app` adds a deep dive on one app. The script deletes its temp copies unless `--keep`. Read the JSON,
then **delete profile.json**.

**2. Go further by hand when it fits:** live behaviour of one app (`syslog live` grep for its bundle id;
`pcap --process <Exe> -c 400` + `pcap_servers.py`, asking the owner to use the app meanwhile, with a
control capture if empty). Join the dots (apps + photo places + labels + screenshot text) into a story.
Label every claim **seen on the phone** or **inference**.

**3. Present it, most surprising first.** Sections: Who / Where / Timeline / Gear / Habits / People &
pets / Money / Apps watching you / Withheld / Out of reach. Concrete dates and counts, plain words.

**Privacy rules. These don't bend.**
- Location is **city-level only**. Never print a street address or coordinates; say that you can see it.
- Never print **other people's names** (from screenshot text or contacts) or identifiers: phone number,
  IMEI, serials, SIM IDs, DSID or vendor IDs.
- The JSON's `withheld` block (street places, screenshot text, sensitive-topic hits such as health,
  legal or money, sensitive places such as hospitals or courts) is for reasoning. Mention it in one line
  **by category only** and offer to spell it out if asked.
- **Don't write the profile to a file** unless the owner asks. Present it in chat.
- Never send personal data to outside services (no online reverse-geocoding).
- At the end, offer to delete any raw copies you made by hand.

**Limits to state plainly:** chats, snaps and app content are out of reach (iOS locks each app's data);
Screen Time is unavailable; Siri search logs hold no search text; face groups are unnamed unless the owner
named them; the search-index category numbers were observed on iOS 27 and may shift on other versions.

**Needs the owner's OK first:** a full backup (`backup2`: adds Messages, call history, notes; big; if
backup encryption is on the owner types the password themselves, never ask for it), and Developer Mode
(for screenshots; the phone restarts).

### Drones

**Before anything: propellers off.** A flight controller on USB can spin motors if a battery is
connected. Work with USB power only unless the task needs the battery. Never power a video transmitter
without its antenna.

Start with `fc_list_ports` (opens nothing): it marks serial ports that look like a flight controller
(`COM5` on Windows, `/dev/ttyACM0` on Linux, `/dev/cu.usbmodem...` on macOS).
<!-- if linux -->
On Linux, two things can block a port: the user not being in the `dialout` group (fix: `sudo usermod -aG
dialout $USER`, then log out and in) and ModemManager grabbing the board for a few seconds after it is
plugged in (fix: wait, or `sudo systemctl stop ModemManager`). The tools' errors say which one it is.
<!-- end -->

**Betaflight / INAV / EmuFlight** (FPV quads, wings; STM32 boards, usually `0483:5740`):
- `fc_identify <port>`: firmware and version, board/target, maker, build date, craft name.
- `fc_status <port>`: battery volts/amps/mAh, RSSI, attitude, sensors found, armed hint. A sensor check:
  ask the user to tilt the quad and call `fc_status` again; roll/pitch should change.
- `fc_cli_read <port> "diff all"`: the complete settings backup. Offer to save it to
  `{{KIT}}/reports/<craft>-diff-<date>.txt` (it's their own config; that's useful before flashing).
  Leaving the CLI restarts the board (nothing is saved), so say that first. Only read-only commands are
  accepted here; the tool refuses `save`, `set` and the rest — use `fc_cli_write` to change settings.
- `fc_cli_write <port> [commands] save=<true|false>`: **change the config** (full-access build only). Pass
  a list of CLI lines — `set <name> = <value>`, `feature`, `serial`, `aux`, `resource`, `led`, `vtx`,
  `defaults`, etc. Do a dry run with `save=false` first (it applies, shows output, then exits without
  persisting and the board restarts), read it back with `fc_cli_read "diff"`, then repeat with `save=true`
  to write EEPROM (the board reboots). Props off, and confirm with the user before you write. It **refuses**
  motor tests, ESC programming and bootloader/flash commands — those stay in Configurator. **Never** use it
  to disable Remote ID, geofencing or other safety or legal features.
- Flashing firmware (and motor tests): point them to Betaflight Configurator (app.betaflight.com in Chrome
  or Edge) or INAV Configurator. Close those apps before using the tools, since they hold the port.

**ArduPilot / PX4** (Pixhawk, Cube, Holybro, Matek...):
- `fc_identify <port>`: autopilot, vehicle type, firmware version, armed state, flight mode, battery.
- `fc_params <port> [match]`: parameters, all or by name fragment (`BATT_`, `FENCE`, `FS_`, `RTL_`).
  Explain what the important ones mean (failsafes, geofence, return-to-launch height).
- `fc_logs <port>`: the flight logs stored on the board. Downloading them: Mission Planner (DataFlash
  Logs) or QGroundControl (Log Download).

**DJI** (vendor `2ca3`): identify with usb-inspector, then by what it exposes:
- Mass storage: the drone's or goggles' storage/SD card. Browse footage as in "USB drives" below.
- Android ADB (some DJI remote controllers): the Android section applies; stick to read-only tools.
- Flight records live in the DJI Fly app on the phone. On Android try `pull` from
  `/sdcard/Android/data/dji.go.v5/files/FlightRecord` (newer Android may block it). On iPhone they're out
  of reach; use the app's own export. DJI firmware and calibration: DJI Assistant 2 (Windows/macOS).

**EdgeTX / OpenTX radios** (RadioMaster, Jumper, TBS): in USB storage mode the SD card appears as a
drive. `MODELS/` holds model setups, `LOGS/*.csv` holds per-flight telemetry (RSSI, link quality,
battery, GPS). Offer to read and summarize a log: lowest RSSI, voltage sag, flight time. In joystick mode
the radio works as a game controller for simulators (Liftoff, Velocidrone, Uncrashed).

**ExpressLRS / ESP32 hardware** shows up as CP210x/CH340/Espressif serial: identify only, and point to
the ExpressLRS Configurator for flashing.

Never help disable Remote ID, geofencing or other safety and legal features.

### Serial / dev boards

Use the **serial-inspector** MCP tools:
- `serial_list_ports`: read-only; every serial port with the chip's VID/PID.
- `serial_query`: open a port, optionally send one line, read the reply for a few seconds (one-shot).
  Sending can change what the board does, so confirm with the user first.

For an ESP chip's firmware, dump it, then analyse the dump with Ghidra. Writing or erasing a chip is
destructive: explicit and confirmed only.
<!-- if windows -->
`{{KIT}}/tools/esptool.ps1 --port COM5 read-flash 0 0x400000 dump.bin`
<!-- end -->
<!-- if unix -->
`{{ESPTOOL}} --port <port> read-flash 0 0x400000 dump.bin`
<!-- end -->

### USB drives (mass storage)

Find the drive, then read it with normal file tools. Only read; never format, repair or write unless the
user asks for exactly that.
<!-- if windows -->
`{{KIT}}/tools/usb-storage.ps1` lists USB disks and their drive letters. `-Drive E:` also lists the top
of that drive. It is read-only and refuses non-USB drives.
<!-- end -->
<!-- if macos -->
`diskutil list external` lists USB disks; their volumes are mounted under `/Volumes/<name>`.
usb-inspector shows the disk (`disk /dev/disk4`) next to the device.
<!-- end -->
<!-- if linux -->
usb-inspector shows the disk and where it's mounted (`disk /dev/sdb (/dev/sdb1 mounted at ...)`).
`lsblk -o NAME,TRAN,SIZE,LABEL,MOUNTPOINTS` lists every disk (TRAN `usb` = USB). Desktops mount them
under `/media/$USER` or `/run/media/$USER`; if a drive isn't mounted, `udisksctl mount -b /dev/sdb1`
mounts it for the user without sudo (or they open it in the file manager).
<!-- end -->

### Firmware / binaries (Ghidra)

Only if Ghidra was installed (`{{KIT}}/ghidra` exists). Two ways in:

<!-- if windows -->
- **Headless, no window (prefer this):**
  `{{KIT}}/tools/ghidra-headless.ps1 -Binary 'C:\path\to\file'`. It prints a
  `http://127.0.0.1:<port>/mcp` URL to use as a Ghidra MCP endpoint, analyzes as it starts ("still
  loading" at first), and stops on Ctrl+C. `-Project <dir>` keeps the analysis.
- **GUI mode:** for a program open in Ghidra's window, the `ghidra` MCP server talks to the plugin at
  `127.0.0.1:8080`. One-time: start `{{KIT}}/ghidra/ghidra_*_PUBLIC/ghidraRun.bat`, accept the user
  agreement, `File > Configure > Developer > GhidraMCPPlugin`, open a program.

The plugin's server is localhost-only: if Windows shows a Java firewall prompt, the user clicks **Cancel**.
<!-- end -->
<!-- if unix -->
- **Headless, no window (prefer this):**
  `{{GHIDRA_PY}} -I {{KIT}}/tools/ghidra_headless.py /path/to/file`. It prints a
  `http://127.0.0.1:<port>/mcp` URL to use as a Ghidra MCP endpoint, analyzes as it starts ("still
  loading" at first), and stops on Ctrl+C. `--project <dir>` keeps the analysis. Run it in the
  background; it keeps serving until stopped.
- **GUI mode:** for a program open in Ghidra's window, the `ghidra` MCP server talks to the plugin at
  `127.0.0.1:8080`. One-time: start `{{KIT}}/ghidra/ghidra_*_PUBLIC/ghidraRun`, accept the user
  agreement, `File > Configure > Developer > GhidraMCPPlugin`, open a program.

The plugin's server is localhost-only: if the system asks whether Java may accept incoming network
connections, the user clicks **Deny**.
<!-- end -->

### Bluetooth

Use the **bt-inspector** MCP tools. They only listen: nothing is paired, connected to or sent.
- `bt_status`: is Bluetooth on, and which devices are paired (connected or not; battery levels on macOS).
- `bt_scan [seconds] [trackers_only]`: what's around over Bluetooth Low Energy: a plain guess at what each
  thing is (iPhone, AirPods, watch, heart-rate strap, keyboard, beacon...), its maker, and how close it is
  from signal strength. Addresses rotate for privacy, so don't promise to track a device over hours.

**"Is an AirTag / tracker following me?"** Trackers are flagged as `tracker` (Apple Find My incl.
AirTags, Samsung SmartTag, Tile, Google Find My Device, DULT). `separated: true` means it's away from its
owner, which is how a tracker planted on someone looks, but also how lost keys and strangers' bags look.
So one scan proves nothing. Do this: scan, ask the user to move somewhere else (a walk or a short drive,
5+ minutes), scan again. A separated tracker that `kept_showing_up` is the real warning sign; relay the
`advice` calmly (how to make it beep, check bags and car; if they feel unsafe, police or a domestic-
violence helpline before removing it, since it can be evidence). Ask whether they or someone travelling
with them own AirTags or tags before alarming them.
<!-- if macos -->
The first scan makes macOS ask whether this app may use Bluetooth: the user clicks Allow (or later:
System Settings > Privacy & Security > Bluetooth).
<!-- end -->
<!-- if linux -->
Linux needs BlueZ running with a powered adapter (`bluetoothctl power on`); the error says which.
<!-- end -->

### Wi-Fi and the local network

Use the **net-inspector** MCP tools, and only on a network the user owns or runs (their home or their
own business). If it's a hotel, café, school or employer's network, don't scan it.
- `wifi_status`: the network this computer is on: signal (with a plain verdict), band, channel, security
  (flags open, WEP and old WPA), the router's address.
- `wifi_nearby`: networks around, with notes on weak security and crowded 2.4 GHz channels (which channel
  to move the router to).
<!-- if windows -->
  Windows only lists them when Location is on (the error says where to switch it on).
<!-- end -->
- `lan_devices`: "what's on my Wi-Fi?": every device with maker, name, model and a kind (router, printer,
  TV/streamer, speaker, camera, smart home, NAS, console, computer, phone/laptop). Present it grouped by
  kind, then the unknowns. Devices with a *private (random) address* are phones, tablets or laptops: the
  user can match them in Settings > Wi-Fi on each device, or in their router's app. Asleep devices can be
  missed; run it again.
- `lan_device_detail <ip>`: one device in depth: its open services and security notes (Telnet, FTP, an
  open camera stream, remote desktop, a plain-http admin page) with what to do about each.

**"Is someone on my Wi-Fi?"** Run `lan_devices`, go through the list with the user, and put aside what
they recognise. For anything left: check the router's app/page for its name, and if still unknown, change
the Wi-Fi password (WPA2 or WPA3) and reconnect their own devices.
<!-- if windows -->
The first scan may show a Windows Firewall prompt for Python: allowing it on **private networks** is fine
(it only listens for devices announcing themselves on the home network); with Cancel it still works but
finds fewer names.
<!-- end -->

### Phone spyware check

Only for the user's **own** phone, at their request. Amnesty's MVT (the engine underneath) is licensed only
for use with the phone owner's explicit, informed, uncoerced consent. Before starting, say in plain words
what is read (installed apps, settings, profiles; for the deep check a full bug report or backup with
messages and history) and that raw data is deleted right after. Never check someone else's phone, even
"for their safety", unless that person is here, asks for it and agrees themselves; never secretly.

1. **Quick check (about a minute, read-only):** phone connected and unlocked (Android: USB debugging on;
   iPhone: trusted).
   - Android: `{{PY}} -I {{KIT}}/tools/spyware_check.py android-quick [--serial <serial>]`
   - iPhone: `{{PY}} -I {{KIT}}/tools/spyware_check.py ios-quick [--udid <udid>]`

   It checks every app against the public spyware and stalkerware lists (Amnesty, Citizen Lab, the Echap
   stalkerware list; updated weekly by itself, or with `update-iocs`) and looks for the access stalkerware
   needs: Accessibility or notification access, device admin, MDM/configuration profiles, apps from
   outside the app stores, hidden icons, enterprise-signed apps, jailbreak/TrollStore, old security
   patches.
2. **Deep check (offer it after the quick one; 10-60 minutes):** MVT on a full Android bug report
   (`android-deep`) or an iPhone backup (`ios-deep`; needs free disk space about the size of the phone's
   used storage). Run it in the background. If the iPhone's backups are encrypted, the tool prints a
   decrypt command: the **owner** runs it in their own terminal and types the password there. Never ask
   for, see or type the backup password. `--keep` keeps the raw data (only if the owner asks).
3. **Tell them the result** from `verdict`, `findings` and `advice`:
   - `critical` = matched known spyware/stalkerware. Say so calmly and lead with the safety advice: if
     someone may be watching them, removing it can alert that person and the app can be evidence; get
     help from a safe device first (the advice lists Amnesty, Access Now and abuse hotlines).
   - `high` / `review` = warning signs, not proof. Ask "do you recognise this app?" for each. Password
     managers, smartwatch apps and work profiles legitimately have some of this access.
   - Clean = no **known** spyware. Always add that it can't prove a phone is clean.

## Shortcut: one-shot triage

`{{PY}} -I {{KIT}}/tools/triage.py` identifies and classifies everything plugged in and writes
`{{KIT}}/reports/triage-<timestamp>.md`. Handy when several things are connected.

## When something doesn't work

1. Tools missing in this session: open a **new** session (tools load at start).
2. Run the doctor and relay its plain-English fixes: `{{PY}} -I {{KIT}}/tools/doctor.py`
<!-- if windows -->
3. Repair or upgrade: the user double-clicks `{{KIT}}/Setup.cmd` (or you run
   `powershell -NoProfile -ExecutionPolicy Bypass -File {{KIT}}/install.ps1 -Yes -Ghidra <yes|no> -AppleDevices <yes|no>`
   after asking them those two questions). It keeps what works and rebuilds what's missing. Run from
   Claude Code it exits with code 4: Claude Code doesn't let scripts add MCP servers silently, so run
   each line of `{{KIT}}/logs/register-commands.ps1` as its own PowerShell step (the user approves
   each), then the doctor. If it says files are locked, the AI app must be fully quit first, so the user
   runs Setup.cmd themselves.
<!-- end -->
<!-- if unix -->
3. Repair or upgrade: `bash {{KIT}}/setup.sh --yes --ghidra <yes|no>` (ask the user about Ghidra first).
   It keeps what works and rebuilds what's missing. Run from Claude Code it exits with code 4: Claude
   Code doesn't let scripts add MCP servers silently, so run each line of
   `{{KIT}}/logs/register-commands.sh` as its own step (the user approves each), then the doctor. On
   Linux it lists any one-time system steps (serial-port group, Android udev rules, usbmuxd) at the
   end; those need the user's password, so the user runs them.
<!-- end -->
4. Install logs: `{{KIT}}/logs/install-*.log`. Other AI apps read the servers from
   `{{KIT}}/mcp-servers.json` (rewritten on every setup run).

## Safety

- Own hardware only (or hardware you have the owner's permission to change). Identify with the read-only
  usb-inspector tools first, and read before you write.
- Confirm before any device-changing action: adb installs/writes/reboots and shell commands that change
  the phone, `serial_query` sending bytes, `fc_cli_read`/`fc_cli_write` (both restart the board; a write
  persists only with `save=true`), flashing or erasing a chip, installing or removing iPhone apps.
- The hard stops don't move, in any mode: no MSP/MAVLink arming or motor/RC writes (there is no code path
  for them), no ArduPilot/PX4 parameter writes, `fc_cli_write` refuses motor tests and flashing, and you
  never help defeat Remote ID, geofencing or failsafes. These are not toggles; don't route around them.
- Full vs safe build: the default gives full read-write access (adb shell on, Betaflight/INAV writes on).
  A `--safe` install turns those off (`ADB_MCP_ALLOW_SHELL=0`, `GADGETLENS_FC_ALLOW_WRITE=0`); respect
  whichever the user installed and don't re-enable anything yourself.
- Drones: propellers off for any bench work; never help disable Remote ID, geofencing or failsafes.
- Networks: only the user's own (home or own business). Bluetooth: listen only, and don't help anyone
  find, follow or identify a person from their devices; tracker checks are for the user's own safety.
- Spyware checks: the owner's own phone, with informed consent; delete raw data after; never handle
  their passwords.
