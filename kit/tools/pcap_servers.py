"""Decode a process-filtered iPhone pcapng: who did the app talk to, how much, and over what.

Usage: python -I snap_decode.py <app.pcapng> <dns.pcapng>
Reads TLS ClientHello SNI (TCP) and decrypts QUIC v1 Initial packets (public, RFC 9001 keys)
to recover the server name. Payloads beyond the handshake stay encrypted and are not touched.
"""
import collections
import ipaddress
import struct
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand, HKDF
from pcapng import FileScanner
from pcapng.blocks import EnhancedPacket, SimplePacket

QUIC_V1_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")


def packets(path):
    with open(path, "rb") as fh:
        for blk in FileScanner(fh):
            if isinstance(blk, (EnhancedPacket, SimplePacket)):
                ts = getattr(blk, "timestamp", 0) or 0
                yield ts, bytes(blk.packet_data)


def ip_layer(data):
    """Return (src, dst, proto, l4bytes) or None. Handles raw IP or an Ethernet header."""
    for off in (0, 14, 4, 16):
        if len(data) <= off:
            continue
        v = data[off] >> 4
        if v == 4 and len(data) >= off + 20:
            ihl = (data[off] & 0x0F) * 4
            total = struct.unpack("!H", data[off + 2:off + 4])[0]
            if ihl < 20 or total < ihl:
                continue
            src = ipaddress.ip_address(data[off + 12:off + 16])
            dst = ipaddress.ip_address(data[off + 16:off + 20])
            return src, dst, data[off + 9], data[off + ihl:off + total]
        if v == 6 and len(data) >= off + 40:
            plen = struct.unpack("!H", data[off + 4:off + 6])[0]
            src = ipaddress.ip_address(data[off + 8:off + 24])
            dst = ipaddress.ip_address(data[off + 24:off + 40])
            return src, dst, data[off + 6], data[off + 40:off + 40 + plen]
    return None


def is_local(ip):
    return ip.is_private or ip.is_link_local or ip.is_loopback or ip.is_multicast


def hkdf_label(secret, label, length):
    full = b"tls13 " + label
    info = struct.pack("!HB", length, len(full)) + full + b"\x00"
    return HKDFExpand(hashes.SHA256(), length, info).derive(secret)


def varint(buf, i):
    first = buf[i]
    n = 1 << (first >> 6)
    v = first & 0x3F
    for k in range(1, n):
        v = (v << 8) | buf[i + k]
    return v, i + n


def quic_initial_crypto(dgram):
    """Decrypt a client QUIC v1 Initial packet; return (dcid, [(offset, data)]) or None."""
    if len(dgram) < 30 or (dgram[0] & 0xF0) != 0xC0 or dgram[1:5] != b"\x00\x00\x00\x01":
        return None
    i = 5
    dlen = dgram[i]; i += 1
    dcid = dgram[i:i + dlen]; i += dlen
    slen = dgram[i]; i += 1 + slen
    tlen, i = varint(dgram, i); i += tlen
    length, i = varint(dgram, i)
    pn_off = i
    import hashlib
    import hmac
    initial = hmac.new(QUIC_V1_SALT, dcid, hashlib.sha256).digest()  # HKDF-Extract
    client = hkdf_label(initial, b"client in", 32)
    key, iv, hp = hkdf_label(client, b"quic key", 16), hkdf_label(client, b"quic iv", 12), hkdf_label(client, b"quic hp", 16)
    sample = dgram[pn_off + 4:pn_off + 20]
    if len(sample) < 16:
        return None
    enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    mask = enc.update(sample) + enc.finalize()
    first = dgram[0] ^ (mask[0] & 0x0F)
    pn_len = (first & 0x03) + 1
    pn_bytes = bytes(b ^ m for b, m in zip(dgram[pn_off:pn_off + pn_len], mask[1:1 + pn_len]))
    header = bytes([first]) + dgram[1:pn_off] + pn_bytes
    pn = int.from_bytes(pn_bytes, "big")
    nonce = bytes(a ^ b for a, b in zip(iv, pn.to_bytes(12, "big")))
    ct = dgram[pn_off + pn_len:pn_off + length]
    try:
        plain = AESGCM(key).decrypt(nonce, ct, header)
    except Exception:
        return None
    frames, j = [], 0
    while j < len(plain):
        t = plain[j]
        if t == 0x00 or t == 0x01:
            j += 1
        elif t == 0x06:
            off, j = varint(plain, j + 1)
            ln, j = varint(plain, j)
            frames.append((off, plain[j:j + ln])); j += ln
        elif t in (0x02, 0x03):
            _, j = varint(plain, j + 1); _, j = varint(plain, j)
            cnt, j = varint(plain, j); _, j = varint(plain, j)
            for _ in range(cnt):
                _, j = varint(plain, j); _, j = varint(plain, j)
            if t == 0x03:
                for _ in range(3):
                    _, j = varint(plain, j)
        else:
            break
    return dcid, frames


def client_hello_info(hs):
    """Parse a TLS handshake ClientHello; return (sni, alpn)."""
    try:
        if hs[0] != 1:
            return None, None
        i = 4 + 2 + 32
        i += 1 + hs[i]
        i += 2 + struct.unpack("!H", hs[i:i + 2])[0]
        i += 1 + hs[i]
        end = i + 2 + struct.unpack("!H", hs[i:i + 2])[0]
        i += 2
        sni = alpn = None
        while i + 4 <= min(end, len(hs)):
            et, el = struct.unpack("!HH", hs[i:i + 4])
            body = hs[i + 4:i + 4 + el]
            if et == 0 and len(body) > 5:
                n = struct.unpack("!H", body[3:5])[0]
                sni = body[5:5 + n].decode("ascii", "replace")
            elif et == 16 and len(body) > 3:
                alpn = body[3:3 + body[2]].decode("ascii", "replace")
            i += 4 + el
        return sni, alpn
    except Exception:
        return None, None


def dns_map(path):
    names = {}
    for _, data in packets(path):
        lay = ip_layer(data)
        if not lay or lay[2] != 17:
            continue
        udp = lay[3]
        sport = struct.unpack("!H", udp[0:2])[0]
        if sport != 53:
            continue
        msg = udp[8:]
        try:
            qd, an = struct.unpack("!HH", msg[4:8])

            def name_at(i, depth=0):
                labels = []
                while True:
                    ln = msg[i]
                    if ln == 0:
                        return ".".join(labels), i + 1
                    if ln & 0xC0 == 0xC0:
                        ptr = struct.unpack("!H", msg[i:i + 2])[0] & 0x3FFF
                        rest, _ = name_at(ptr, depth + 1)
                        labels.append(rest)
                        return ".".join(labels), i + 2
                    labels.append(msg[i + 1:i + 1 + ln].decode("ascii", "replace"))
                    i += 1 + ln

            i = 12
            qname = None
            for _ in range(qd):
                qname, i = name_at(i)
                i += 4
            for _ in range(an):
                _, i = name_at(i)
                rtype, _, _, rdlen = struct.unpack("!HHIH", msg[i:i + 10])
                rdata = msg[i + 10:i + 10 + rdlen]
                if rtype == 1 and rdlen == 4:
                    names[ipaddress.ip_address(rdata)] = qname
                elif rtype == 28 and rdlen == 16:
                    names[ipaddress.ip_address(rdata)] = qname
                i += 10 + rdlen
        except Exception:
            continue
    return names


def main(app_pcap, dns_pcap):
    dns = dns_map(dns_pcap) if dns_pcap else {}
    flows = collections.defaultdict(lambda: {"up": 0, "down": 0, "pk": 0, "sni": set(), "alpn": set(), "first": None, "last": None})
    quic_parts = collections.defaultdict(list)
    quic_owner = {}
    total = 0
    # The phone's own public IPv6 address is not "private", so find it: per IP family, the
    # address talking to the most distinct peers is the phone.
    peers = collections.defaultdict(set)
    for _, data in packets(app_pcap):
        lay = ip_layer(data)
        if lay:
            peers[lay[0]].add(lay[1]); peers[lay[1]].add(lay[0])
    phone = set()
    for fam in (4, 6):
        cands = [(len(p), a) for a, p in peers.items() if a.version == fam and not is_local(a)]
        if cands:
            phone.add(max(cands)[1])

    def mine(a):
        return a in phone or is_local(a)

    for ts, data in packets(app_pcap):
        lay = ip_layer(data)
        if not lay:
            continue
        src, dst, proto, l4 = lay
        if proto not in (6, 17) or len(l4) < 8:
            continue
        if mine(src) and mine(dst):
            continue  # local-only traffic (mDNS etc.)
        sport, dport = struct.unpack("!HH", l4[0:4])
        outbound = mine(src)
        remote, rport = (dst, dport) if outbound else (src, sport)
        key = (str(remote), rport, "TCP" if proto == 6 else "UDP")
        f = flows[key]
        f["pk"] += 1
        f["up" if outbound else "down"] += len(data)
        f["first"] = f["first"] or ts
        f["last"] = ts
        total += len(data)
        if proto == 6 and outbound:
            off = (l4[12] >> 4) * 4
            pl = l4[off:]
            if len(pl) > 6 and pl[0] == 0x16 and pl[1] == 0x03:
                sni, alpn = client_hello_info(pl[5:])
                if sni: f["sni"].add(sni)
                if alpn: f["alpn"].add(alpn)
        if proto == 17 and outbound:
            res = quic_initial_crypto(l4[8:])
            if res:
                dcid, frames = res
                quic_parts[dcid].extend(frames)
                quic_owner[dcid] = key
    for dcid, frames in quic_parts.items():
        buf = bytearray()
        for off, chunk in sorted(frames):
            if off <= len(buf):
                buf[off:off + len(chunk)] = chunk
        sni, alpn = client_hello_info(bytes(buf))
        f = flows[quic_owner[dcid]]
        if sni: f["sni"].add(sni)
        if alpn: f["alpn"].add(alpn)
        f["quic"] = True
    print(f"packets bytes total: {total}  flows: {len(flows)}")
    rows = sorted(flows.items(), key=lambda kv: -(kv[1]["up"] + kv[1]["down"]))
    for (ip, port, proto), f in rows:
        name = ",".join(sorted(f["sni"])) or dns.get(ipaddress.ip_address(ip), "?")
        kind = "QUIC" if f.get("quic") else proto
        dur = (f["last"] - f["first"]) if f["first"] else 0
        print(f"{name:45} {ip:40} {kind}:{port:<5} down {f['down']/1e3:9.1f} KB  up {f['up']/1e3:8.1f} KB  pkts {f['pk']:5}  {','.join(sorted(f['alpn']))}  span {dur:.0f}s")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
