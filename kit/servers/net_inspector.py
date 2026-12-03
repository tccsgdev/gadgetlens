#!/usr/bin/env python3
"""net-inspector: an MCP server that answers "what's on my Wi-Fi?" on Windows, macOS and Linux.

Tools
  * wifi_status        the Wi-Fi this computer is on: name, signal, band, channel, security.
  * wifi_nearby        Wi-Fi networks around, with plain notes (open or outdated security, busy channels).
  * lan_devices        every device on the local network: IP, MAC maker, name, kind (router, printer,
                       TV, speaker, camera, phone, computer...) from the neighbour table, mDNS/Bonjour,
                       SSDP/UPnP and reverse DNS.
  * lan_device_detail  one device in depth: its UPnP description, web page title, and which common
                       services it has open, with security notes (Telnet, FTP, open camera streams...).

Safety
  * Only the local network: every address must be private (RFC 1918) and inside a subnet this
    computer is on; anything else is refused. Scans are capped at 512 addresses.
  * Discovery is what devices already announce (mDNS, SSDP) plus one harmless UDP packet per address
    so the OS learns its MAC. lan_device_detail opens and closes TCP connections to a fixed list of
    ports and reads one web page title; nothing is logged in to, changed or sent beyond that.
  * Only use it on networks the user owns or runs.

Usage
  python -I net_inspector.py                 MCP server on stdio
  python -I net_inspector.py --wifi | --nearby | --lan | --detail IP     print JSON
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.request
from typing import Any

IS_WINDOWS = os.name == "nt"
IS_MAC = sys.platform == "darwin"
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
MAX_HOSTS = 512


def _run(argv: list[str], timeout: int = 30) -> tuple[int, str]:
    try:
        cp = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace",
                            timeout=timeout, stdin=subprocess.DEVNULL, creationflags=_NO_WINDOW)
        return cp.returncode, cp.stdout + cp.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, str(exc)


# --------------------------------------------------------------------------- #
# Wi-Fi: parsers are pure functions so tests can feed them captured output
# --------------------------------------------------------------------------- #

def _band(freq_or_channel: Any) -> str | None:
    try:
        v = float(str(freq_or_channel).split()[0])
    except (ValueError, IndexError):
        return None
    if v > 1000:  # MHz
        return "2.4 GHz" if v < 3000 else ("5 GHz" if v < 5925 else "6 GHz")
    return "2.4 GHz" if v <= 14 else "5 GHz"


def _security_note(sec: str | None) -> str | None:
    s = (sec or "").upper()
    if not s or s in ("OPEN", "NONE", "--") or "OPEN" in s:
        return "open network: no password, anyone nearby can join and see unencrypted traffic"
    if "WEP" in s:
        return "WEP security is broken and can be cracked in minutes"
    if ("WPA" in s and "WPA2" not in s and "WPA3" not in s) or "TKIP" in s:
        return "old WPA/TKIP security: switch the router to WPA2 or WPA3"
    return None


def parse_netsh_interfaces(text: str) -> dict[str, Any]:
    kv: dict[str, str] = {}
    for line in text.splitlines():
        m = re.match(r"^\s{2,}([^:]+?)\s*:\s(.*)$", line)
        if m and m.group(1).strip() not in kv:
            kv[m.group(1).strip()] = m.group(2).strip()
    if not kv or kv.get("State", "").lower() != "connected":
        return {"connected": False, "adapter": kv.get("Description")}
    return {"connected": True, "ssid": kv.get("SSID"), "bssid": kv.get("AP BSSID") or kv.get("BSSID"),
            "signal_percent": int(kv["Signal"].rstrip("%")) if kv.get("Signal", "").rstrip("%").isdigit() else None,
            "channel": kv.get("Channel"), "band": kv.get("Band") or _band(kv.get("Channel")),
            "radio": kv.get("Radio type"), "security": kv.get("Authentication"), "cipher": kv.get("Cipher"),
            "link_mbps": kv.get("Receive rate (Mbps)"), "adapter": kv.get("Description")}


def parse_netsh_networks(text: str) -> list[dict[str, Any]]:
    nets: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for line in text.splitlines():
        m = re.match(r"^SSID \d+ : ?(.*)$", line.strip())
        if m:
            cur = {"ssid": m.group(1).strip() or "(hidden network)", "bssids": []}
            nets.append(cur)
            continue
        if cur is None:
            continue
        kv = re.match(r"^\s*([^:]+?)\s*:\s(.*)$", line)
        if not kv:
            continue
        k, v = kv.group(1).strip(), kv.group(2).strip()
        if k == "Authentication":
            cur["security"] = v
        elif k.startswith("BSSID"):
            cur["bssids"].append({"bssid": v})
        elif cur["bssids"] and k in ("Signal", "Channel", "Band", "Radio type"):
            cur["bssids"][-1][k.lower().replace(" ", "_")] = v
    out = []
    for n in nets:
        best = max(n["bssids"], key=lambda b: int(str(b.get("signal", "0")).rstrip("%") or 0), default={})
        sig = str(best.get("signal", "")).rstrip("%")
        out.append({"ssid": n["ssid"], "security": n.get("security"), "signal_percent": int(sig) if sig.isdigit() else None,
                    "channel": best.get("channel"), "band": best.get("band") or _band(best.get("channel")),
                    "access_points": len(n["bssids"])})
    return out


def parse_nmcli(text: str, fields: list[str]) -> list[dict[str, str]]:
    """nmcli -t output: ':'-separated, with '\\:' escaping colons inside values (BSSIDs)."""
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = [p.replace("\x00", ":") for p in line.replace("\\:", "\x00").split(":")]
        if len(parts) == len(fields):
            rows.append(dict(zip(fields, parts)))
    return rows


def _mac_airport() -> dict[str, Any]:
    code, out = _run(["/usr/sbin/system_profiler", "SPAirPortDataType", "-json"], 60)
    try:
        ifaces = json.loads(out)["SPAirPortDataType"][0]["spairport_airport_interfaces"]
    except (ValueError, KeyError, IndexError, TypeError):
        return {}
    return next((i for i in ifaces if "spairport_current_network_information" in i or
                 "spairport_airport_other_local_wireless_networks" in i), ifaces[0] if ifaces else {})


def _mac_net(n: dict[str, Any]) -> dict[str, Any]:
    ch = str(n.get("spairport_network_channel", ""))
    sig = re.match(r"(-?\d+)", str(n.get("spairport_signal_noise", "")))
    return {"ssid": n.get("_name"), "channel": ch.split()[0] if ch else None, "band": _band(ch.split()[0]) if ch else None,
            "security": str(n.get("spairport_security_mode", "")).replace("spairport_security_mode_", "") or None,
            "signal_dbm": int(sig.group(1)) if sig else None, "phy": n.get("spairport_network_phymode")}


def wifi_status() -> dict[str, Any]:
    if IS_WINDOWS:
        code, out = _run(["netsh", "wlan", "show", "interfaces"])
        res = parse_netsh_interfaces(out) if code == 0 else {"connected": False, "error": out.strip()[:300]}
    elif IS_MAC:
        cur = _mac_airport().get("spairport_current_network_information")
        res = {"connected": bool(cur), **(_mac_net(cur) if cur else {})}
        if cur and (not res.get("ssid") or "redacted" in str(res.get("ssid")).lower()):
            res["note"] = "macOS hides the network name unless this app has Location access (System Settings > Privacy & Security > Location Services)."
    else:
        f = ["ACTIVE", "SSID", "BSSID", "CHAN", "FREQ", "RATE", "SIGNAL", "SECURITY"]
        code, out = _run(["nmcli", "-t", "-f", ",".join(f), "dev", "wifi"])
        if code == 127:
            return {"connected": None, "error": "nmcli (NetworkManager) isn't available, so Wi-Fi details can't be read here."}
        act = next((r for r in parse_nmcli(out, f) if r["ACTIVE"] == "yes"), None)
        res = {"connected": bool(act)}
        if act:
            res.update({"ssid": act["SSID"], "bssid": act["BSSID"], "channel": act["CHAN"], "band": _band(act["FREQ"]),
                        "signal_percent": int(act["SIGNAL"]) if act["SIGNAL"].isdigit() else None,
                        "link_mbps": act["RATE"], "security": act["SECURITY"] or "open"})
    if res.get("connected"):
        if (note := _security_note(res.get("security"))):
            res["security_note"] = note
        sig = res.get("signal_percent")
        if sig is not None:
            res["signal_plain"] = ("excellent" if sig >= 80 else "good" if sig >= 60 else "fair" if sig >= 40
                                   else "weak: expect slow speeds and drop-outs")
    res["local_networks"] = [{"interface": i, "address": str(a), "network": str(n)} for i, a, n in local_networks()]
    gw = default_gateway()
    if gw:
        res["router"] = gw
    return res


def _channel_notes(nets: list[dict[str, Any]]) -> list[str]:
    counts: dict[str, int] = {}
    for n in nets:
        if n.get("band") == "2.4 GHz" and n.get("channel"):
            counts[str(n["channel"]).split()[0]] = counts.get(str(n["channel"]).split()[0], 0) + 1
    if not counts:
        return []
    busiest = sorted(counts.items(), key=lambda kv: -kv[1])
    note = "2.4 GHz channels in use: " + ", ".join(f"{c} ({k} network{'s' * (k > 1)})" for c, k in busiest)
    quiet = [c for c in ("1", "6", "11") if counts.get(c, 0) == min(counts.get(x, 0) for x in ("1", "6", "11"))]
    return [note, f"If your router is on a crowded 2.4 GHz channel, channel {quiet[0]} is the least used of 1/6/11 here."]


def wifi_nearby() -> dict[str, Any]:
    if IS_WINDOWS:
        code, out = _run(["netsh", "wlan", "show", "networks", "mode=bssid"])
        if code != 0 or "location" in out.lower() and "permission" in out.lower():
            return {"ok": False, "error": out.strip()[:400],
                    "hint": "Windows 11 only lists nearby networks when Location is on: Settings > Privacy & security "
                            "> Location > Location services and 'Let desktop apps access your location'."}
        nets = parse_netsh_networks(out)
    elif IS_MAC:
        nets = [_mac_net(n) for n in _mac_airport().get("spairport_airport_other_local_wireless_networks", [])]
    else:
        f = ["SSID", "BSSID", "CHAN", "FREQ", "SIGNAL", "SECURITY"]
        code, out = _run(["nmcli", "-t", "-f", ",".join(f), "dev", "wifi", "list"])
        if code != 0:
            return {"ok": False, "error": "nmcli (NetworkManager) isn't available, so nearby networks can't be listed."}
        best: dict[str, dict[str, Any]] = {}
        for r in parse_nmcli(out, f):
            key = r["SSID"] or f"(hidden) {r['BSSID']}"
            sig = int(r["SIGNAL"]) if r["SIGNAL"].isdigit() else 0
            if key not in best or sig > (best[key]["signal_percent"] or 0):
                best[key] = {"ssid": key, "security": r["SECURITY"] or "open", "signal_percent": sig,
                             "channel": r["CHAN"], "band": _band(r["FREQ"])}
        nets = list(best.values())
    for n in nets:
        if (note := _security_note(n.get("security"))):
            n["note"] = note
    nets.sort(key=lambda n: -(n.get("signal_percent") or (n.get("signal_dbm") or -100) + 100))
    return {"ok": True, "count": len(nets), "networks": nets, "notes": _channel_notes(nets)}


# --------------------------------------------------------------------------- #
# Local network: which subnets, the router, the neighbour (ARP) table
# --------------------------------------------------------------------------- #

def local_networks() -> list[tuple[str, ipaddress.IPv4Address, ipaddress.IPv4Network]]:
    """(interface, our address, network) for every private IPv4 subnet this computer is on."""
    out = []
    try:
        import psutil
        for name, addrs in psutil.net_if_addrs().items():
            for a in addrs:
                if a.family == socket.AF_INET and a.netmask:
                    iface = ipaddress.IPv4Interface(f"{a.address}/{a.netmask}")
                    if iface.ip.is_private and not iface.ip.is_loopback and not iface.ip.is_link_local:
                        out.append((name, iface.ip, iface.network))
    except ImportError:
        pass
    if not out:  # fall back to the address of the default route, assuming a /24
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("192.0.2.1", 9))  # TEST-NET address: nothing is sent
                ip = ipaddress.IPv4Address(s.getsockname()[0])
            if ip.is_private:
                out.append(("default", ip, ipaddress.IPv4Network(f"{ip}/24", strict=False)))
        except OSError:
            pass
    return out


def _allowed(ip: str) -> ipaddress.IPv4Network | None:
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return None
    if not addr.is_private or addr.is_loopback:
        return None
    return next((n for _, _, n in local_networks() if addr in n), None)


def default_gateway() -> str | None:
    if IS_WINDOWS:
        code, out = _run(["route", "print", "-4", "0.0.0.0"])
        m = re.search(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", out, re.M)
    elif IS_MAC:
        code, out = _run(["route", "-n", "get", "default"])
        m = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", out)
    else:
        try:
            for line in open("/proc/net/route", encoding="ascii").read().splitlines()[1:]:
                f = line.split()
                if len(f) > 2 and f[1] == "00000000" and f[2] != "00000000":
                    return str(ipaddress.IPv4Address(bytes.fromhex(f[2])[::-1]))
        except OSError:
            pass
        code, out = _run(["ip", "route", "show", "default"])
        m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
    return m.group(1) if m else None


def _norm_mac(mac: str) -> str | None:
    parts = re.split(r"[:-]", mac.strip())
    if len(parts) != 6:
        return None
    try:
        b = [int(p, 16) for p in parts]
    except ValueError:
        return None
    if b == [0] * 6 or b == [255] * 6 or b[0] & 1:  # incomplete, broadcast or multicast
        return None
    return ":".join(f"{x:02x}" for x in b)


def parse_neighbors(text: str) -> dict[str, str]:
    """{ip: mac} from `arp -a` (Windows/macOS), `ip neigh` or /proc/net/arp (Linux)."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        ip = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
        mac = re.search(r"\b([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})\b", line)
        if ip and mac and "FAILED" not in line and "INCOMPLETE" not in line.upper():
            m = _norm_mac(mac.group(1))
            if m:
                out[ip.group(1)] = m
    return out


def neighbor_table() -> dict[str, str]:
    if IS_WINDOWS:
        return parse_neighbors(_run(["arp", "-a"])[1])
    if IS_MAC:
        return parse_neighbors(_run(["arp", "-an"])[1])
    try:
        text = open("/proc/net/arp", encoding="ascii").read()
    except OSError:
        text = _run(["ip", "neigh", "show"])[1]
    return parse_neighbors(text)


def _wake_hosts(nets: list[ipaddress.IPv4Network], ours: set[str]) -> int:
    """One UDP datagram to the discard port of each address, so the OS resolves its MAC (ARP)."""
    sent = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setblocking(False)
        for net in nets:
            for host in net.hosts():
                if str(host) in ours:
                    continue
                try:
                    s.sendto(b"", (str(host), 9))
                    sent += 1
                except OSError:
                    pass
                if sent % 64 == 0:
                    time.sleep(0.02)
    return sent


_VIRTUAL = re.compile(r"vEthernet|WSL|Hyper-V|VirtualBox|VMware|vmnet|docker|^br-|^veth|virbr|^utun|^tailscale|^zt|^tun|^tap",
                      re.I)


def _scan_nets() -> list[ipaddress.IPv4Network]:
    """The real home/office network: the subnet holding the router, else any non-virtual one."""
    nets = []
    gw = default_gateway()
    found = local_networks()
    with_router = [x for x in found if gw and ipaddress.IPv4Address(gw) in x[2]]
    for _, ip, net in with_router or [x for x in found if not _VIRTUAL.search(x[0])]:
        if net.num_addresses > MAX_HOSTS:  # big office/VPN ranges: just the /24 around us
            net = ipaddress.IPv4Network(f"{ip}/24", strict=False)
        if net not in nets:
            nets.append(net)
    return nets


# --------------------------------------------------------------------------- #
# Who is who: MAC maker, mDNS/Bonjour, SSDP/UPnP, reverse DNS
# --------------------------------------------------------------------------- #

def mac_vendor(mac: str) -> tuple[str | None, bool]:
    """(maker, randomized). Phones and laptops use random 'private' MACs that name no maker."""
    first = int(mac[:2], 16)
    if first & 0x02:
        return None, True
    try:
        from netaddr import EUI
        return EUI(mac).oui.registration().org, False
    except Exception:  # noqa: BLE001 - unknown OUI, or netaddr missing
        return None, False


# service type -> (kind, plain description)
MDNS_KINDS = {
    "_googlecast._tcp": ("tv/streamer", "Chromecast / Google TV / Nest speaker"),
    "_airplay._tcp": ("tv/streamer", "AirPlay receiver (Apple TV, smart TV, Mac)"),
    "_raop._tcp": ("speaker", "AirPlay speaker"),
    "_spotify-connect._tcp": ("speaker", "Spotify Connect speaker"),
    "_sonos._tcp": ("speaker", "Sonos speaker"),
    "_amzn-wplay._tcp": ("tv/streamer", "Amazon Fire TV"),
    "_androidtvremote2._tcp": ("tv/streamer", "Android / Google TV"),
    "_ipp._tcp": ("printer", "printer"), "_ipps._tcp": ("printer", "printer"),
    "_printer._tcp": ("printer", "printer"), "_pdl-datastream._tcp": ("printer", "printer"),
    "_uscan._tcp": ("printer", "scanner"), "_scanner._tcp": ("printer", "scanner"),
    "_hap._tcp": ("smart home", "HomeKit accessory"), "_homekit._tcp": ("smart home", "HomeKit hub"),
    "_matter._tcp": ("smart home", "Matter device"), "_matterc._udp": ("smart home", "Matter device (setup mode)"),
    "_meshcop._udp": ("smart home", "Thread border router"), "_hue._tcp": ("smart home", "Philips Hue bridge"),
    "_esphomelib._tcp": ("smart home", "ESPHome device"), "_home-assistant._tcp": ("smart home", "Home Assistant"),
    "_miio._udp": ("smart home", "Xiaomi smart device"), "_elg._tcp": ("smart home", "Elgato light"),
    "_companion-link._tcp": ("apple", "Apple device (iPhone, iPad, Mac, Apple TV)"),
    "_rdlink._tcp": ("apple", "Apple device"), "_apple-mobdev2._tcp": ("phone", "iPhone or iPad"),
    "_smb._tcp": ("computer", "file sharing (Windows/Mac/NAS)"), "_afpovertcp._tcp": ("computer", "Mac file sharing"),
    "_workstation._tcp": ("computer", "computer"), "_ssh._tcp": ("computer", "SSH server"),
    "_sftp-ssh._tcp": ("computer", "SSH server"), "_rfb._tcp": ("computer", "screen sharing (VNC)"),
    "_adisk._tcp": ("nas", "Time Machine backup disk"), "_octoprint._tcp": ("3d printer", "OctoPrint 3D printer"),
    "_nvstream._tcp": ("computer", "NVIDIA GameStream / Moonlight host"),
    "_http._tcp": ("", "web page"), "_https._tcp": ("", "web page"), "_device-info._tcp": ("", "device info"),
}


KEY_TYPES = ("_googlecast._tcp", "_airplay._tcp", "_raop._tcp", "_ipp._tcp", "_printer._tcp", "_hap._tcp",
             "_companion-link._tcp", "_smb._tcp", "_spotify-connect._tcp", "_sonos._tcp", "_matter._tcp")


def mdns_browse(seconds: float = 6.0) -> dict[str, list[dict[str, Any]]]:
    """{ip: [services]} from mDNS/Bonjour. Lists every advertised service type, then resolves each."""
    try:
        from zeroconf import IPVersion, ServiceBrowser, Zeroconf, ZeroconfServiceTypes
    except ImportError:
        return {}
    found: dict[str, list[dict[str, Any]]] = {}
    zc = Zeroconf(ip_version=IPVersion.V4Only)
    try:
        # Ask what service types exist (cheap, one query), plus the few that matter most; browsing all
        # ~45 known types at once floods the network and loses answers.
        types = set(ZeroconfServiceTypes.find(zc=zc, timeout=2.5))
        types |= {f"{t}.local." for t in KEY_TYPES}
        names: list[tuple[str, str]] = []

        class _L:
            def add_service(self, zc_, type_, name):
                names.append((type_, name))

            def update_service(self, *a):
                pass

            def remove_service(self, *a):
                pass

        browsers = [ServiceBrowser(zc, t, _L()) for t in sorted(types)]
        time.sleep(max(3.0, seconds - 2.5))
        for b in browsers:
            b.cancel()
        with cf.ThreadPoolExecutor(8) as ex:
            infos = list(ex.map(lambda tn: (tn[0], tn[1], zc.get_service_info(tn[0], tn[1], timeout=2000)),
                                list(dict.fromkeys(names))))
        for type_, name, info in infos:
            if not info:
                continue
            txt = {}
            for k, v in (info.properties or {}).items():
                try:
                    txt[k.decode()] = v.decode("utf-8", "replace") if isinstance(v, bytes) else v
                except (AttributeError, UnicodeDecodeError):
                    continue
            short = type_.removesuffix(".local.")
            entry = {"type": short, "name": name.removesuffix("." + type_).replace("\\032", " "),
                     "port": info.port, "server": (info.server or "").removesuffix("."),
                     "model": txt.get("md") or txt.get("model") or txt.get("ty") or txt.get("am") or txt.get("product"),
                     "friendly_name": txt.get("fn") or txt.get("n")}
            for ip in info.parsed_addresses(IPVersion.V4Only):
                found.setdefault(ip, []).append(entry)
    finally:
        zc.close()
    return found


def parse_ssdp(packet: str) -> dict[str, str]:
    h = {}
    for line in packet.splitlines()[1:]:
        k, sep, v = line.partition(":")
        if sep:
            h[k.strip().upper()] = v.strip()
    return h


def ssdp_discover(seconds: float = 3.0) -> dict[str, dict[str, str]]:
    """{ip: headers} from UPnP devices answering an SSDP M-SEARCH (TVs, routers, consoles, cameras)."""
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
           "MX: 2\r\nST: ssdp:all\r\n\r\n").encode()
    out: dict[str, dict[str, str]] = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as s:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        s.settimeout(0.3)
        try:
            for _ in range(2):
                s.sendto(msg, ("239.255.255.250", 1900))
        except OSError:
            return out
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            try:
                data, (ip, _) = s.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            h = parse_ssdp(data.decode("utf-8", "replace"))
            cur = out.setdefault(ip, {})
            for k in ("SERVER", "LOCATION", "ST"):
                if h.get(k) and k not in cur:
                    cur[k] = h[k]
    return out


def upnp_description(location: str) -> dict[str, str]:
    """friendlyName/manufacturer/model from a UPnP description URL on the local network."""
    m = re.match(r"https?://(\d+\.\d+\.\d+\.\d+)(:\d+)?/", location or "")
    if not m or not _allowed(m.group(1)):
        return {}
    try:
        with urllib.request.urlopen(location, timeout=2) as r:  # noqa: S310 - local, checked address
            xml = r.read(65536).decode("utf-8", "replace")
    except (OSError, ValueError):
        return {}
    out = {}
    for tag in ("friendlyName", "manufacturer", "modelName", "modelNumber", "modelDescription"):
        t = re.search(rf"<{tag}>([^<]{{1,120}})</{tag}>", xml)
        if t:
            out[tag] = t.group(1).strip()
    return out


def _reverse_dns(ips: list[str]) -> dict[str, str]:
    def one(ip: str) -> tuple[str, str | None]:
        try:
            return ip, socket.gethostbyaddr(ip)[0]
        except OSError:
            return ip, None
    with cf.ThreadPoolExecutor(16) as ex:
        return {ip: name for ip, name in ex.map(one, ips) if name and name != ip}


_VENDOR_KINDS = [  # (regex on maker/model/server text, kind)
    (r"hikvision|dahua|reolink|wyze|amcrest|arlo|ring|blink|eufy|axis comm|uniview|foscam|lorex|swann|tp-link.*tapo c", "camera"),
    (r"roku|vizio|lg electronics|samsung.*tv|sony.*bravia|tcl|hisense|chromecast|fire ?tv|apple tv", "tv/streamer"),
    (r"sonos|bose|denon|yamaha|harman|marantz", "speaker"),
    (r"hewlett|hp inc|epson|canon|brother|xerox|lexmark|kyocera|ricoh", "printer"),
    (r"synology|qnap|western digital|seagate|netgear.*readynas|asustor|terramaster", "nas"),
    (r"nintendo|sony interactive|playstation|xbox|valve", "game console"),
    (r"espressif|tuya|shelly|philips lighting|signify|ecobee|nest|wemo|belkin|lifx|wiz|meross|govee|ikea", "smart home"),
    (r"raspberry", "computer (Raspberry Pi)"),
    (r"netgear|tp-link|asus|linksys|ubiquiti|eero|arris|technicolor|sagemcom|zyxel|mikrotik|cisco|huawei|actiontec|calix|plume|nokia", "network gear"),
]


def classify(dev: dict[str, Any]) -> str:
    if dev.get("is_router"):
        return "router"
    if dev.get("is_this_computer"):
        return "this computer"
    kinds = {MDNS_KINDS.get(s["type"], ("", ""))[0] for s in dev.get("services", [])} - {""}
    for kind in ("printer", "3d printer", "tv/streamer", "nas", "smart home", "speaker", "phone", "apple", "computer"):
        if kind in kinds:  # a smart TV also announces AirPlay audio and Spotify: the most specific kind wins
            return kind
    text = " ".join(str(dev.get(k) or "") for k in ("vendor", "model", "upnp_server", "upnp_manufacturer", "name")).lower()
    for pattern, kind in _VENDOR_KINDS:
        if re.search(pattern, text):
            return kind
    if dev.get("random_mac"):
        return "phone, tablet or laptop (private address)"
    return "unknown"


def lan_devices(seconds: float = 8.0, resolve_upnp: bool = True) -> dict[str, Any]:
    nets = _scan_nets()
    if not nets:
        return {"ok": False, "error": "This computer isn't on a private local network (home or office Wi-Fi/Ethernet)."}
    ours = {str(ip) for _, ip, _ in local_networks()}
    seconds = max(3.0, min(float(seconds), 20.0))
    with cf.ThreadPoolExecutor(2) as ex:
        mdns_f = ex.submit(mdns_browse, seconds)
        ssdp_f = ex.submit(ssdp_discover, min(3.0, seconds))
        woken = _wake_hosts(nets, ours)
        mdns, ssdp = mdns_f.result(), ssdp_f.result()
    time.sleep(1.0)
    neigh = neighbor_table()
    gateway = default_gateway()
    ips = set(neigh) | set(mdns) | set(ssdp) | ours
    ips = {ip for ip in ips if any(ipaddress.IPv4Address(ip) in n for n in nets)}
    rdns = _reverse_dns(sorted(ips))
    devices = []
    for ip in sorted(ips, key=lambda x: ipaddress.IPv4Address(x)):
        mac = neigh.get(ip)
        vendor, random_mac = mac_vendor(mac) if mac else (None, False)
        dev: dict[str, Any] = {"ip": ip, "mac": mac, "vendor": vendor, "random_mac": random_mac,
                               "hostname": rdns.get(ip), "is_router": ip == gateway, "is_this_computer": ip in ours,
                               "services": mdns.get(ip, [])}
        names = [s.get("friendly_name") or s.get("name") for s in dev["services"] if s.get("name")]
        models = [s["model"] for s in dev["services"] if s.get("model")]
        if ip in ssdp:
            dev["upnp_server"] = ssdp[ip].get("SERVER")
            if resolve_upnp and ssdp[ip].get("LOCATION"):
                d = upnp_description(ssdp[ip]["LOCATION"])
                names += [d["friendlyName"]] if d.get("friendlyName") else []
                models += [" ".join(x for x in (d.get("manufacturer"), d.get("modelName")) if x)] if d.get("modelName") else []
                dev["upnp_manufacturer"] = d.get("manufacturer")
        dev["name"] = names[0] if names else (rdns.get(ip) or None)
        dev["model"] = models[0] if models else None
        dev["kind"] = classify(dev)
        dev["services"] = sorted({MDNS_KINDS.get(s["type"], ("", s["type"]))[1] for s in dev["services"]})
        if dev["random_mac"] and dev["kind"] not in ("router", "this computer"):
            dev["note"] = "uses a private (random) Wi-Fi address, as phones, tablets and laptops do"
        devices.append({k: v for k, v in dev.items() if v not in (None, [], False) or k in ("ip",)})
    kinds: dict[str, int] = {}
    for d in devices:
        kinds[d["kind"]] = kinds.get(d["kind"], 0) + 1
    return {"ok": True, "networks": [str(n) for n in nets], "router": gateway, "count": len(devices),
            "by_kind": kinds, "devices": devices, "probed_addresses": woken,
            "note": "Devices that are asleep or block discovery may not show up; run it again to catch more."}


# --------------------------------------------------------------------------- #
# One device in depth
# --------------------------------------------------------------------------- #

PORTS = {
    21: ("FTP", "file transfer without encryption: passwords travel in plain text"),
    22: ("SSH", None), 23: ("Telnet", "unencrypted remote login: a classic hacking target, turn it off"),
    53: ("DNS", None), 80: ("web page", None), 139: ("Windows file sharing (old)", None),
    443: ("secure web page", None), 445: ("file sharing (SMB)", None),
    554: ("RTSP video stream", "camera video stream: make sure it needs a password"),
    1883: ("MQTT (smart home messages)", "unencrypted smart-home messaging: should not be reachable from outside"),
    3389: ("Remote Desktop", "remote control of a Windows PC: keep it off unless you use it"),
    5000: ("web/UPnP service", None), 5900: ("VNC screen sharing", "remote screen control: make sure it has a strong password"),
    7547: ("TR-069 ISP management", None), 8008: ("Chromecast", None), 8009: ("Chromecast", None),
    8080: ("web page (alternate)", None), 8443: ("secure web page (alternate)", None),
    8123: ("Home Assistant", None), 9100: ("printer (raw printing)", None), 62078: ("iPhone sync", None),
}


def _tcp_open(ip: str, port: int) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=0.8):
            return True
    except OSError:
        return False


def _page_title(ip: str, port: int) -> str | None:
    scheme = "https" if port in (443, 8443) else "http"
    try:
        import ssl
        ctx = ssl._create_unverified_context()  # noqa: S323 - home devices use self-signed certificates
        with urllib.request.urlopen(f"{scheme}://{ip}:{port}/", timeout=2, context=ctx) as r:  # noqa: S310
            html = r.read(32768).decode("utf-8", "replace")
            t = re.search(r"<title[^>]*>([^<]{1,120})</title>", html, re.I)
            server = r.headers.get("Server")
            return " - ".join(x for x in (t.group(1).strip() if t else None, server) if x) or None
    except Exception:  # noqa: BLE001 - many devices answer oddly; a title is a bonus
        return None


def lan_device_detail(ip: str) -> dict[str, Any]:
    if not _allowed(ip):
        return {"ok": False, "error": f"{ip} isn't a private address on this computer's own network; refused."}
    with cf.ThreadPoolExecutor(16) as ex:
        open_ports = [p for p, ok in zip(PORTS, ex.map(lambda p: _tcp_open(ip, p), PORTS)) if ok]
    neigh = neighbor_table()
    mac = neigh.get(ip)
    vendor, random_mac = mac_vendor(mac) if mac else (None, False)
    out: dict[str, Any] = {"ok": True, "ip": ip, "mac": mac, "vendor": vendor, "random_mac": random_mac,
                           "open": [{"port": p, "service": PORTS[p][0]} for p in open_ports]}
    try:
        out["hostname"] = socket.gethostbyaddr(ip)[0]
    except OSError:
        pass
    titles = {p: t for p in open_ports if p in (80, 443, 5000, 8080, 8443, 8123) and (t := _page_title(ip, p))}
    if titles:
        out["web_pages"] = {str(p): t for p, t in titles.items()}
    ssdp = ssdp_discover(2.0).get(ip)
    if ssdp and ssdp.get("LOCATION"):
        out["upnp"] = upnp_description(ssdp["LOCATION"]) or {"server": ssdp.get("SERVER")}
    out["security_notes"] = [f"port {p} ({PORTS[p][0]}): {PORTS[p][1]}" for p in open_ports if PORTS[p][1]]
    if 80 in open_ports and 443 not in open_ports:
        out["security_notes"].append("its web page is plain http: a login there is sent unencrypted on your network")
    return out


# --------------------------------------------------------------------------- #
# MCP server
# --------------------------------------------------------------------------- #

def serve() -> None:
    import anyio
    from mcp.server.mcpserver import MCPServer
    from mcp.types import ToolAnnotations

    ro = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True)
    server = MCPServer(
        name="net-inspector",
        version="1.0.0",
        instructions=(
            "See the Wi-Fi and the local network. wifi_status: the network this computer is on (signal, band, "
            "security). wifi_nearby: networks around. lan_devices: every device on the local network with its maker, "
            "name and kind (router, printer, TV, speaker, camera, phone...). lan_device_detail: one device's open "
            "services and security notes. Local, private addresses only; use only on networks the user owns or runs."
        ),
    )

    @server.tool(annotations=ro)
    async def wifi_status() -> dict[str, Any]:
        """The Wi-Fi network this computer is connected to: name, signal strength, band (2.4/5/6 GHz), channel,
        security type with a plain note if it's weak, the router's address and the local subnet. Read-only."""
        return await anyio.to_thread.run_sync(globals()["wifi_status"])

    @server.tool(annotations=ro)
    async def wifi_nearby() -> dict[str, Any]:
        """Wi-Fi networks in range: name, signal, band, channel, security, with notes on open or outdated
        security and crowded 2.4 GHz channels. Read-only (Windows needs Location turned on for this)."""
        return await anyio.to_thread.run_sync(globals()["wifi_nearby"])

    @server.tool(annotations=ro)
    async def lan_devices(seconds: float = 8.0) -> dict[str, Any]:
        """Every device on this computer's local network ("what's on my Wi-Fi?"): IP, MAC address and its maker,
        name, model and a kind guess (router, printer, TV/streamer, speaker, camera, smart home, NAS, game
        console, phone/laptop...). Uses the devices' own announcements (mDNS/Bonjour, SSDP/UPnP), reverse DNS
        and the neighbour table (one empty UDP packet per address so the OS learns each MAC). Local network
        only, at most 512 addresses. Args: seconds: listening time, 3-20 (default 8)."""
        return await anyio.to_thread.run_sync(globals()["lan_devices"], seconds)

    @server.tool(annotations=ro)
    async def lan_device_detail(ip: str) -> dict[str, Any]:
        """One local device in depth: which common services it has open (web page, file sharing, camera
        stream, Telnet, remote desktop, printer...), its web page title, its UPnP description, and security
        notes in plain words. Opens and closes TCP connections to ~20 fixed ports; logs in to nothing.
        Private addresses on this computer's own network only. Args: ip: e.g. "192.168.1.23"."""
        return await anyio.to_thread.run_sync(globals()["lan_device_detail"], ip)

    server.run()


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Wi-Fi and local network inspector (MCP server with no options).")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--wifi", action="store_true")
    g.add_argument("--nearby", action="store_true")
    g.add_argument("--lan", action="store_true")
    g.add_argument("--detail", metavar="IP")
    args = ap.parse_args(argv)
    if not (args.wifi or args.nearby or args.lan or args.detail):
        serve()
        return
    result = (wifi_status() if args.wifi else wifi_nearby() if args.nearby else
              lan_devices() if args.lan else lan_device_detail(args.detail))
    sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False, default=str))


if __name__ == "__main__":
    main()
