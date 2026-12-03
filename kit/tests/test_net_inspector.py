#!/usr/bin/env python3
"""Network-free tests for net_inspector's parsers and classifiers, fed with captured command output
from Windows (netsh, arp -a), macOS (arp -an) and Linux (nmcli, /proc/net/arp, ip neigh).

  python -I tests/test_net_inspector.py      # exit 0 = all pass, 1 = a failure
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "servers"))
import net_inspector as ni  # noqa: E402

PASS, FAIL = 0, 0


def check(name: str, cond: bool) -> None:
    global PASS, FAIL
    PASS, FAIL = PASS + bool(cond), FAIL + (not cond)
    print(f"  {'PASS' if cond else 'FAIL'}  {name}")


NETSH_IF = """
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6 AX201 160MHz
    State                  : connected
    SSID                   : HomeNet
    AP BSSID               : aa:bb:cc:dd:ee:ff
    Band                   : 5 GHz
    Channel                : 44
    Radio type             : 802.11ax
    Authentication         : WPA2-Personal
    Cipher                 : CCMP
    Receive rate (Mbps)    : 1201
    Signal                 : 91%
"""
w = ni.parse_netsh_interfaces(NETSH_IF)
check("netsh: connected with SSID", w["connected"] and w["ssid"] == "HomeNet")
check("netsh: signal 91 and band 5 GHz", w["signal_percent"] == 91 and w["band"] == "5 GHz")
check("netsh: disconnected adapter", ni.parse_netsh_interfaces("    State : disconnected\n")["connected"] is False)

NETSH_NETS = """
SSID 1 : HomeNet
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : aa:bb:cc:dd:ee:01
         Signal             : 40%
         Radio type         : 802.11ac
         Band               : 5 GHz
         Channel            : 44
    BSSID 2                 : aa:bb:cc:dd:ee:02
         Signal             : 88%
         Radio type         : 802.11n
         Band               : 2.4 GHz
         Channel            : 6
SSID 2 : CoffeeShop
    Network type            : Infrastructure
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : 11:22:33:44:55:66
         Signal             : 30%
         Channel            : 6
SSID 3 :
    Authentication          : WPA3-Personal
    BSSID 1                 : 11:22:33:44:55:77
         Signal             : 20%
         Channel            : 1
"""
nets = {n["ssid"]: n for n in ni.parse_netsh_networks(NETSH_NETS)}
check("netsh nearby: 3 networks incl. hidden", len(nets) == 3 and "(hidden network)" in nets)
check("netsh nearby: strongest access point wins", nets["HomeNet"]["signal_percent"] == 88 and nets["HomeNet"]["channel"] == "6")
check("netsh nearby: 2 access points counted", nets["HomeNet"]["access_points"] == 2)
check("open network flagged", "open network" in (ni._security_note(nets["CoffeeShop"]["security"]) or ""))
check("WPA3 not flagged (negative control)", ni._security_note("WPA3-Personal") is None)
check("WEP flagged", "broken" in (ni._security_note("WEP") or ""))
check("old WPA/TKIP flagged", "old WPA" in (ni._security_note("WPA1") or ""))
notes = ni._channel_notes([{"band": "2.4 GHz", "channel": "6"}, {"band": "2.4 GHz", "channel": "6"},
                           {"band": "2.4 GHz", "channel": "1"}])
check("channel advice suggests the quiet channel 11", "channel 11" in notes[-1])

NMCLI = "yes:HomeNet:AA\\:BB\\:CC\\:DD\\:EE\\:FF:44:5220 MHz:540 Mbit/s:82:WPA2\nno:Other:11\\:22\\:33\\:44\\:55\\:66:1:2412 MHz:65 Mbit/s:30:\n"
rows = ni.parse_nmcli(NMCLI, ["ACTIVE", "SSID", "BSSID", "CHAN", "FREQ", "RATE", "SIGNAL", "SECURITY"])
check("nmcli: escaped colons in BSSID kept", rows[0]["BSSID"] == "AA:BB:CC:DD:EE:FF" and rows[0]["SIGNAL"] == "82")
check("nmcli: frequency -> band", ni._band(rows[0]["FREQ"]) == "5 GHz" and ni._band("2412 MHz") == "2.4 GHz")
check("band from channel", ni._band("11") == "2.4 GHz" and ni._band("149") == "5 GHz" and ni._band("6115 MHz") == "6 GHz")

ARP_WIN = """
Interface: 192.168.1.20 --- 0x7
  Internet Address      Physical Address      Type
  192.168.1.1           a4-2b-b0-12-34-56     dynamic
  192.168.1.33          3e-11-22-33-44-55     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.251           01-00-5e-00-00-fb     static
"""
ARP_MAC = "? (192.168.1.1) at a4:2b:b0:12:34:56 on en0 ifscope [ethernet]\n? (192.168.1.40) at 0:1b:2c:3:4:5 on en0 ifscope [ethernet]\n? (192.168.1.41) at (incomplete) on en0 ifscope [ethernet]\n"
PROC_ARP = ("IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.168.1.1      0x1         0x2         a4:2b:b0:12:34:56     *        wlan0\n"
            "192.168.1.50     0x1         0x0         00:00:00:00:00:00     *        wlan0\n")
win = ni.parse_neighbors(ARP_WIN)
check("arp -a (Windows): router + phone, broadcast/multicast dropped", win == {"192.168.1.1": "a4:2b:b0:12:34:56",
                                                                              "192.168.1.33": "3e:11:22:33:44:55"})
mac = ni.parse_neighbors(ARP_MAC)
check("arp -an (macOS): short octets padded, incomplete dropped", mac.get("192.168.1.40") == "00:1b:2c:03:04:05"
      and "192.168.1.41" not in mac)
check("/proc/net/arp: all-zero (unresolved) dropped", ni.parse_neighbors(PROC_ARP) == {"192.168.1.1": "a4:2b:b0:12:34:56"})
check("ip neigh format", ni.parse_neighbors("192.168.1.9 dev eth0 lladdr 00:11:22:33:44:55 REACHABLE\n"
                                            "192.168.1.8 dev eth0 FAILED\n") == {"192.168.1.9": "00:11:22:33:44:55"})
check("random (private) MAC detected", ni.mac_vendor("3e:11:22:33:44:55") == (None, True))
check("global MAC not treated as random (negative control)", ni.mac_vendor("a4:2b:b0:12:34:56")[1] is False)

SSDP = ("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: http://192.168.1.60:8060/\r\n"
        "SERVER: Roku/12.0.0 UPnP/1.0 Roku/12.0.0\r\nST: roku:ecp\r\n\r\n")
h = ni.parse_ssdp(SSDP)
check("SSDP headers parsed", h["LOCATION"] == "http://192.168.1.60:8060/" and h["SERVER"].startswith("Roku"))
check("upnp_description refuses a non-local URL", ni.upnp_description("http://8.8.8.8/desc.xml") == {})

check("classify: router wins", ni.classify({"is_router": True, "services": [{"type": "_http._tcp"}]}) == "router")
check("classify: smart TV over speaker", ni.classify({"services": [{"type": "_spotify-connect._tcp"},
                                                                   {"type": "_airplay._tcp"}]}) == "tv/streamer")
check("classify: printer from mDNS", ni.classify({"services": [{"type": "_ipp._tcp"}]}) == "printer")
check("classify: camera from maker", ni.classify({"vendor": "Hangzhou Hikvision Digital Technology", "services": []}) == "camera")
check("classify: Roku from UPnP server", ni.classify({"upnp_server": "Roku/12.0 UPnP/1.0", "services": []}) == "tv/streamer")
check("classify: private MAC -> phone/laptop", ni.classify({"random_mac": True, "services": []}).startswith("phone"))
check("classify: nothing known -> unknown (negative control)", ni.classify({"services": []}) == "unknown")
check("lan_device_detail refuses a public address", ni.lan_device_detail("8.8.8.8")["ok"] is False)
check("lan_device_detail refuses garbage", ni.lan_device_detail("not-an-ip")["ok"] is False)

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
