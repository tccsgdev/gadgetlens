#!/usr/bin/env python3
"""Phone-free tests for spyware_check: adb/pymobiledevice3 output parsers, STIX2 indicator loading,
the Android and iPhone risk assessment, and the MVT result summary.

  python -I tests/test_spyware_check.py      # exit 0 = all pass, 1 = a failure
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import spyware_check as sc  # noqa: E402

PASS, FAIL = 0, 0


def check(name: str, cond: bool) -> None:
    global PASS, FAIL
    PASS, FAIL = PASS + bool(cond), FAIL + (not cond)
    print(f"  {'PASS' if cond else 'FAIL'}  {name}")


# --- parsers ----------------------------------------------------------------------------------
pk = sc.parse_packages("package:com.whatsapp  installer=com.android.vending\npackage:com.spy.app  installer=null\n"
                       "package:com.example.side\n")
check("pm list: installers read, null -> None", pk == {"com.whatsapp": "com.android.vending", "com.spy.app": None,
                                                        "com.example.side": None})
check("accessibility setting parsed", sc.parse_components("com.spy.app/.Svc:com.lastpass.lpandroid/com.lastpass.A")
      == {"com.spy.app", "com.lastpass.lpandroid"})
check("'null' setting -> nothing", sc.parse_components("null") == set() and sc.parse_components("") == set())
DP = """Current Device Policy Manager state:
  Enabled Device Admins (User 0, provisioningState: 0):
    com.spy.app/.AdminReceiver:
      uid=10234
      admin=ComponentInfo{com.spy.app/com.spy.app.AdminReceiver}
  Device Owner:
    admin=ComponentInfo{com.corp.mdm/com.corp.mdm.Admin}
    name=Corp MDM
    package=com.corp.mdm
"""
admins, owner = sc.parse_device_policy(DP)
check("device admins found", admins == {"com.spy.app", "com.corp.mdm"})
check("device owner found", owner == "com.corp.mdm")
check("no admins on a clean phone", sc.parse_device_policy("Current Device Policy Manager state:\n") == (set(), None))
check("launcher apps parsed", sc.parse_launcher("com.whatsapp/.HomeActivity\ncom.android.chrome/com.google.android.apps.chrome.Main\n")
      == {"com.whatsapp", "com.android.chrome"})

# --- STIX2 indicators -------------------------------------------------------------------------
tmp = Path(tempfile.mkdtemp(prefix="spytest-"))
(tmp / "x_main_2026_stalkerware.stix2").write_text(json.dumps({"type": "bundle", "objects": [
    {"type": "malware", "id": "malware--1", "name": "TheTruthSpy"},
    {"type": "indicator", "id": "indicator--1", "pattern": "[app:id='com.spy.app']"},
    {"type": "relationship", "source_ref": "indicator--1", "target_ref": "malware--1"},
    {"type": "indicator", "id": "indicator--2", "pattern": "[configuration-profile:id='ABCD-1234']"},
    {"type": "indicator", "id": "indicator--3", "pattern": "[domain-name:value='evil.example']"}]}), encoding="utf-8")
iocs = sc.load_indicators(tmp)
check("app id indicator loaded with its malware name", iocs["app:id"] == {"com.spy.app": "TheTruthSpy"})
check("profile indicator loaded", "abcd-1234" in iocs["configuration-profile:id"])
check("domain indicators ignored by the quick check", "evil.example" not in json.dumps(iocs))
empty = {"app:id": {}, "configuration-profile:id": {}}

# --- Android assessment -----------------------------------------------------------------------
props = {"ro.product.manufacturer": "Google", "ro.product.model": "Pixel 8", "ro.build.version.release": "16",
         "ro.build.version.security_patch": "2020-01-05"}
r = sc.assess_android(props, pk, {"com.spy.app"}, set(), {"com.spy.app"}, None, {"com.whatsapp"}, iocs)
spy = next(f for f in r["findings"] if f["app"] == "com.spy.app")
check("android: known stalkerware -> critical verdict", r["verdict"].startswith("MATCHES") and spy["severity"] == "critical")
check("android: its powers explained", any("Accessibility" in w for w in spy["why"]) and any("no home-screen icon" in w for w in spy["why"]))
check("android: old security patch flagged", r["facts"]["security_patch_months_old"] > 12 and "over a year old" in r["advice"][0])
check("android: safety-first advice on a match", any("can be evidence" in a for a in r["advice"]))
r = sc.assess_android(props, pk, {"com.example.side"}, set(), set(), None, {"com.whatsapp"}, empty)
check("android: unknown sideloaded app with Accessibility -> high", r["verdict"].startswith("warning") and
      r["findings"][0]["severity"] == "high")
r = sc.assess_android(props, {"com.lastpass.lpandroid": "com.android.vending"}, {"com.lastpass.lpandroid"}, set(), set(),
                      None, {"com.lastpass.lpandroid"}, iocs)
check("android: Play Store password manager with Accessibility -> only 'review'", r["findings"][0]["severity"] == "review"
      and r["verdict"].startswith("nothing known"))
r = sc.assess_android(props, {"com.whatsapp": "com.android.vending"}, set(), set(), set(), None, {"com.whatsapp"}, iocs)
check("android: clean phone -> no known spyware", r["verdict"] == "no known spyware found" and not r["findings"])
check("android: always says a clean result isn't proof", any("not proof" in a for a in r["advice"]))
r = sc.assess_android(props, {"com.whatsapp": "com.android.vending"}, set(), set(), set(), None, set(), empty)
check("android: no indicator lists -> says only warning signs were checked", any("couldn't be downloaded" in a for a in r["advice"]))

# --- iPhone assessment ------------------------------------------------------------------------
profiles = {"ProfileMetadata": {"com.corp.mdm": {"PayloadDisplayName": "Corp MDM", "PayloadOrganization": "Corp",
                                                 "PayloadUUID": "XYZ", "PayloadRemovalDisallowed": True}}}
apps = {"com.burbn.instagram": {"CFBundleDisplayName": "Instagram"},
        "com.opa334.TrollStore": {"CFBundleDisplayName": "TrollStore"},
        "com.spy.app": {"CFBundleDisplayName": "System Service", "ProfileValidated": True}}
r = sc.assess_ios({"ProductType": "iPhone16,1", "ProductVersion": "27.1"}, profiles, apps, iocs)
by = {f.get("app") or f.get("profile"): f for f in r["findings"]}
check("ios: indicator match -> critical", by["System Service (com.spy.app)"]["severity"] == "critical")
check("ios: TrollStore flagged high", by["TrollStore (com.opa334.TrollStore)"]["severity"] == "high")
check("ios: non-removable profile -> high", by["Corp MDM"]["severity"] == "high")
check("ios: ordinary App Store app not flagged (negative control)", "Instagram (com.burbn.instagram)" not in by)
r = sc.assess_ios({"ProductType": "iPhone16,1"}, {}, {"com.burbn.instagram": {}}, iocs)
check("ios: clean -> no known spyware + Lockdown Mode tip", r["verdict"] == "no known spyware found" and
      any("Lockdown Mode" in a for a in r["advice"]))
r = sc.assess_ios({}, {"ProfileMetadata": {"p": {"PayloadUUID": "ABCD-1234"}}}, {}, iocs)
check("ios: profile matching an indicator -> critical", r["findings"][0]["severity"] == "critical")

# --- MVT output summary -----------------------------------------------------------------------
out = tmp / "mvt"
out.mkdir()
(out / "processes.json").write_text("[]", encoding="utf-8")
(out / "packages_detected.json").write_text(json.dumps([{"package_name": "com.spy.app", "matched_indicator": {
    "value": "com.spy.app", "type": "app_ids", "name": "TheTruthSpy", "stix2_file_name": "stalkerware"}}]), encoding="utf-8")
s = sc.summarize_mvt(out)
check("MVT detections summarised", s["findings"][0]["campaign"] == "TheTruthSpy" and s["findings"][0]["where"] == "packages")
check("MVT module count", s["modules_with_results"] == 2)
v = sc._deep_verdict(s, {}, True, "")
check("deep verdict on a detection", v["verdict"].startswith("MATCHES") and not any("deeper check" in a for a in v["advice"]))
check("deep run that produced nothing -> error, not 'clean'", sc._deep_verdict({"findings": [], "modules_with_results": 0},
                                                                               {}, False, "boom")["ok"] is False)
shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
