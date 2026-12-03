# Third-party software in GadgetLens

GadgetLens's own code is MIT-licensed (see `LICENSE`). The components below keep their own licences.

**Included in this kit**

| Component | Where | License |
|---|---|---|
| adb-mcp by FlashZ, commit `84533098932fb0a7c866e3f3b30a6da8d9311f90` | `vendor/adb-mcp/` | MIT (see `vendor/adb-mcp/LICENSE`) |
| usb.ids (Linux USB ID Repository), version 2026.06.26 | `data/usb.ids` | GPL-2.0-or-later or BSD-3-Clause (see the file header) |

**Downloaded by the installer from the original publisher (checked against a pinned fingerprint)**

| Component | Source | License |
|---|---|---|
| Android SDK Platform-Tools r37.0.3 | dl.google.com | Android SDK License (Google) |
| Ghidra 12.2 (optional) | github.com/NationalSecurityAgency/ghidra | Apache-2.0 |
| GhidraMCP 2.0 plugin + bridge (optional) | github.com/LaurieWired/GhidraMCP | Apache-2.0 |
| Python packages (mcp, pyserial, pymavlink, esptool, pymobiledevice3, pyghidra, bleak, zeroconf, netaddr, psutil, ...) | pypi.org, versions pinned in `requirements/` | each package's own license; pymobiledevice3 is GPL-3.0, pymavlink LGPL-3.0, zeroconf LGPL-2.1, bleak MIT, netaddr and psutil BSD |
| MVT (Mobile Verification Toolkit) by Amnesty International | pypi.org (`mvt`), pinned in `requirements/mvt.txt` | MVT License 1.1 (MPL-2.0 based). It may only be used with the device owner's explicit, informed, uncoerced consent |
| Spyware/stalkerware indicator lists (Amnesty Tech, MVT project, Citizen Lab, Echap stalkerware-indicators) | downloaded by MVT at check time from GitHub | each list's own license |
| Python 3.13, Eclipse Temurin JDK 25, Apple Devices (Windows) | winget / Microsoft Store | their own licenses |
| uv 0.13.7 (macOS/Linux, only if no Python 3.13 is found) | github.com/astral-sh/uv | Apache-2.0 or MIT |
| Python 3.13 via uv (python-build-standalone) | github.com/astral-sh/python-build-standalone | PSF License |
| Eclipse Temurin JDK 25.0.5.1 (macOS/Linux, optional, only if no Java 21+ is found) | github.com/adoptium | GPL-2.0 with Classpath Exception |
