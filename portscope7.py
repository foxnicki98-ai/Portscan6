#!/usr/bin/env python3
"""PortScope 7: builds on PortScope 5 and 6. Adds pcapng (read, write, comments, file properties),
service banner grabbing, device profiling and a Recon tab (DNS, web, TLS, whois, trace route).

Needs portscope5.py and portscope6.py in the same folder.   Run:  python3 portscope7.py
For packet/Bluetooth capture and trace route:  sudo -E python3 portscope7.py
Only scan, probe or watch networks and devices you own or have permission to test.
"""
import hashlib
import http.client
import ipaddress
import math
import os
import platform
import queue
import random
import re
import socket
import ssl
import struct
import subprocess
import threading
import time
import tkinter as tk
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from tkinter import filedialog, messagebox, simpledialog, ttk

try:
    import portscope5 as ps
    import portscope6 as p6
    from portscope5 import *
except ImportError:
    raise SystemExit("PortScope 7 builds on PortScope 5 and 6. Put portscope5.py and portscope6.py "
                     "in the same folder as this file.")

MAXP = ps.Capture.MAX

# ---------------------------------------------------------------- extend the earlier versions' data in place
ps.BADGES.extend([
    ("sign", "Sign Reader", "Read 10 service banners", "bronze", "banners", 10),
    ("sleuth", "Service Sleuth", "Read 100 service banners", "silver", "banners", 100),
    ("profiler", "Device Profiler", "Profile 10 devices", "bronze", "profiles", 10),
    ("reconm", "Recon Master", "Profile 50 devices", "silver", "profiles", 50),
    ("digger", "DNS Digger", "Run 10 lookups in the Recon tab", "bronze", "lookups", 10),
    ("recon100", "Recon Veteran", "Run 100 lookups in the Recon tab", "gold", "lookups", 100),
    ("pathfinder", "Path Finder", "Trace 5 routes", "bronze", "traces", 5),
    ("ngwriter", "Next-Gen Writer", "Save 3 pcapng files", "bronze", "ng_saves", 3),
    ("ngreader", "Next-Gen Reader", "Open 3 pcapng files", "bronze", "ng_opens", 3),
    ("notes", "Note Taker", "Add 10 packet comments", "bronze", "comments", 10),
    ("inspector", "Capture Inspector", "View capture properties 10 times", "silver", "props", 10),
])
ps.BY_STAT.clear()
for _b in ps.BADGES:
    ps.BY_STAT.setdefault(_b[4], []).append(_b)
ps.DAILY.extend([
    ("recon1", "Run a Recon lookup", "lookups", 1, 30),
    ("banner3", "Read 3 service banners", "banners", 3, 40),
    ("note1", "Add a packet comment", "comments", 1, 30),
])
ps.DAILY_BY_ID.update({d[0]: d for d in ps.DAILY})
ps.QUIZ.extend([
    ("What is pcapng?", ["The newer capture file format Wireshark uses", "A picture format", "A compression tool",
                         "A chat app"], 0, "pcapng can hold comments, several interfaces and more details than classic pcap."),
    ("What does banner grabbing do?", ["Reads the greeting a service sends", "Steals passwords", "Blocks a port",
                                       "Draws a banner"], 0,
     "Many services announce their name and version when you connect. Only try it where you have permission!"),
    ("Which TTL often hints at Windows?", ["128", "64", "1", "9999"], 0,
     "Windows often starts at 128, Linux and macOS at 64. It's only a hint!"),
    ("Which DNS record says where a domain's email goes?", ["MX", "A", "AAAA", "PTR"], 0,
     "MX records list the mail servers for a domain."),
    ("What does traceroute show?", ["The routers your packets pass through", "Your Wi-Fi password", "Open ports",
                                    "Who owns your IP"], 0,
     "It sends packets with a growing TTL and listens for each router's reply."),
])
ps.JOKES.extend([
    "I tried to read a service's banner. It said: 'Please knock first.' Fair enough.",
    "pcap, meet pcapng. pcapng has comments. pcap is jealous.",
    "Traceroute is just asking every router on the way: 'Is this the way to the internet?'",
])
ps.SAY.update({
    "banner": ["Reading the little signs on each door...", "Let's see what each service says about itself!"],
    "profile": ["Profiling {n} device(s)! Ping, TTL, MAC and more.", "Detective fox on the case: {n} device(s) to profile."],
    "recon": ["Digging for public clues...", "Detective hat on! Gathering information the polite way."],
    "recon_done": ["Report ready! Everything I found is in the box.", "All done. Knowledge is the best tool!"],
    "ng_save": ["Saved as pcapng! Comments and all.", "pcapng saved. That's the modern way!"],
    "comment": ["Note added! Future you will love this.", "Annotated! Detectives take good notes."],
})
ps.SAVE_TYPES.insert(1, ("pcapng (.pcapng)", "*.pcapng"))
p6.MISSIONS[7]["story"] = "The big one for now. Show the wire who's boss!"
p6.MISSIONS.extend([
    {"id": "m9", "name": "Recon Rookie", "patch": "Recon Patch", "xp": 350,
     "story": "Detectives gather clues politely. Let's learn what the internet says about a name.",
     "steps": [("Run a lookup in Recon", "lookups", 1, "Open Recon and press Everything.", "Recon"),
               ("Read 3 service banners", "banners", 3, "Scan something with the banner box ticked.", "Scan ports"),
               ("Profile a device", "profiles", 1, "Find devices, then press Profile selected.", "Find devices")]},
    {"id": "m10", "name": "Next-Gen Archivist", "patch": "Archive Patch", "xp": 400,
     "story": "pcapng is the modern capture format. Let's save, open and annotate one.",
     "steps": [("Save a pcapng file", "ng_saves", 1, "Press Save / convert and pick pcapng.", "Watch traffic"),
               ("Open a pcapng file", "ng_opens", 1, "Press Open and pick your .pcapng.", "Watch traffic"),
               ("Add a packet comment", "comments", 1, "Right-click a packet and choose Add / edit comment.",
                "Watch traffic")]},
])
p6.MISSION_BY_ID.update({m["id"]: m for m in p6.MISSIONS})


# ---------------------------------------------------------------- pcapng and pcap files
LINK_NAMES = {0: "BSD loopback", 1: "Ethernet", 101: "Raw IP", 113: "Linux cooked", 187: "Bluetooth HCI (H4)",
              201: "Bluetooth HCI (H4 + header)", 228: "Raw IPv4", 229: "Raw IPv6"}
FORMATS = [(".pcap", "pcap", "Classic capture. Every tool understands it."),
           (".pcapng", "pcapng", "Modern Wireshark format. Keeps your packet comments."),
           (".csv", "CSV spreadsheet", "Open it in a spreadsheet."),
           (".json", "JSON", "Great for scripts."),
           (".txt", "Text report", "Easy to read.")]


def to_ethernet7(raw, link):
    """Wrap other link types so the rest of PortScope can read them as Ethernet frames."""
    if link == 1:
        return raw
    if link == 113 and len(raw) >= 16:  # Linux cooked capture (tcpdump -i any)
        return b"\0" * 12 + raw[14:16] + raw[16:]
    if link == 0 and len(raw) >= 5:  # BSD loopback: a 4-byte address family comes first
        fam = struct.unpack("<I", raw[:4])[0]
        if fam > 255:
            fam = struct.unpack(">I", raw[:4])[0]
        return b"\0" * 12 + (b"\x08\x00" if fam == 2 else b"\x86\xdd") + raw[4:]
    if link in (101, 228, 229) and raw:
        v6 = link == 229 or (link == 101 and raw[0] >> 4 == 6)
        return b"\0" * 12 + (b"\x86\xdd" if v6 else b"\x08\x00") + raw
    return None


def ng_opts(buf, end):
    out, i = [], 0
    while i + 4 <= len(buf):
        code, ln = struct.unpack(end + "HH", buf[i:i + 4])
        if code == 0:
            break
        out.append((code, bytes(buf[i + 4:i + 4 + ln])))
        i += 4 + (ln + 3) // 4 * 4
    return out


def read_ng(data, recs, meta):
    end, pos, ifs, last_ts = "<", 0, [], 0.0
    while pos + 12 <= len(data):
        if data[pos:pos + 4] == b"\x0a\x0d\x0d\x0a":  # a new section sets the byte order
            end = ">" if data[pos + 8:pos + 12] == b"\x1a\x2b\x3c\x4d" else "<"
        btype, blen = struct.unpack(end + "II", data[pos:pos + 8])
        if blen < 12 or blen % 4 or pos + blen > len(data):
            break
        body = data[pos + 8:pos + blen - 4]
        if btype == 0x0A0D0D0A and len(body) >= 16:
            ifs = []
            major, minor = struct.unpack(end + "HH", body[4:8])
            meta["format"] = f"pcapng {major}.{minor}"
            for code, val in ng_opts(body[16:], end):
                key = {2: "hardware", 3: "os", 4: "app"}.get(code)
                if key:
                    meta[key] = val.decode("utf-8", "replace")
        elif btype == 1 and len(body) >= 8:  # interface description
            link, _, snap = struct.unpack(end + "HHI", body[:8])
            ifc = {"name": "", "desc": "", "link": link, "snaplen": snap, "res": 1e-6, "offset": 0}
            for code, val in ng_opts(body[8:], end):
                if code == 2:
                    ifc["name"] = val.decode("utf-8", "replace")
                elif code == 3:
                    ifc["desc"] = val.decode("utf-8", "replace")
                elif code == 9 and val:
                    ifc["res"] = 2.0 ** -(val[0] & 0x7F) if val[0] & 0x80 else 10.0 ** -val[0]
                elif code == 14 and len(val) >= 8:
                    ifc["offset"] = struct.unpack(end + "q", val[:8])[0]
            ifs.append(ifc)
            meta["ifaces"].append(ifc)
        elif btype == 6 and len(body) >= 20:  # enhanced packet
            ifid, th, tl, cap, _ = struct.unpack(end + "IIIII", body[:20])
            ifc = ifs[ifid] if ifid < len(ifs) else {"link": 1, "res": 1e-6, "offset": 0}
            comment = ""
            for code, val in ng_opts(body[20 + (cap + 3) // 4 * 4:], end):
                if code == 1:
                    comment = val.decode("utf-8", "replace")
            last_ts = ((th << 32) | tl) * ifc["res"] + ifc["offset"]
            recs.append((last_ts, ifc["link"], body[20:20 + cap], comment))
        elif btype == 3 and len(body) >= 4 and ifs:  # simple packet (no timestamp)
            orig = struct.unpack(end + "I", body[:4])[0]
            keep = min(orig, ifs[0]["snaplen"] or orig)
            recs.append((last_ts, ifs[0]["link"], body[4:4 + keep], ""))
        elif btype == 4:  # name resolution records
            i = 0
            while i + 4 <= len(body):
                rtype, rlen = struct.unpack(end + "HH", body[i:i + 4])
                if rtype == 0:
                    break
                meta["names"] += 1
                i += 4 + (rlen + 3) // 4 * 4
        pos += blen
        if len(recs) >= MAXP:
            meta["truncated"] = True
            break


def read_records(path):
    """Read a pcap or pcapng file. Returns ([(time, link_type, raw, comment)], file_info)."""
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        raise ValueError("That file is too small to be a capture.")
    meta = {"file": os.path.basename(path), "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "ifaces": [], "app": "", "os": "", "hardware": "", "names": 0, "format": "", "truncated": False}
    recs = []
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        read_ng(data, recs, meta)
    else:
        kinds = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
                 b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}
        if data[:4] not in kinds:
            raise ValueError("This doesn't look like a .pcap or .pcapng file.")
        end, res = kinds[data[:4]]
        major, minor, _, _, snap, link = struct.unpack(end + "HHiIII", data[4:24])
        link &= 0x0FFFFFFF
        meta["format"] = f"pcap {major}.{minor}"
        meta["ifaces"].append({"name": "", "desc": "", "link": link, "snaplen": snap, "res": res, "offset": 0})
        pos = 24
        while pos + 16 <= len(data):
            sec, frac, incl, _ = struct.unpack(end + "IIII", data[pos:pos + 16])
            recs.append((sec + frac * res, link, data[pos + 16:pos + 16 + incl], ""))
            pos += 16 + incl
            if len(recs) >= MAXP:
                meta["truncated"] = True
                break
    if not recs:
        raise ValueError("No packets found in that file.")
    return recs, meta


def ng_block(btype, body):  # body length must be a multiple of 4
    total = len(body) + 12
    return struct.pack("<II", btype, total) + body + struct.pack("<I", total)


def ng_option(code, val):
    return struct.pack("<HH", code, len(val)) + val + b"\0" * (-len(val) % 4)


def write_pcapng(path, items, link=1):
    """items: (timestamp, raw_bytes, comment_or_None). Wireshark opens the result."""
    end = struct.pack("<HH", 0, 0)
    shb = (struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + ng_option(3, platform.platform().encode()[:200])
           + ng_option(4, b"PortScope 7") + end)
    idb = (struct.pack("<HHI", link, 0, 262144 if link == 1 else 65535) + ng_option(2, b"portscope")
           + ng_option(9, b"\x06") + end)
    with open(path, "wb") as f:
        f.write(ng_block(0x0A0D0D0A, shb))
        f.write(ng_block(1, idb))
        for ts, raw, comment in items:
            t = int(ts * 1_000_000)
            body = struct.pack("<IIIII", 0, t >> 32, t & 0xFFFFFFFF, len(raw), len(raw)) + raw + b"\0" * (-len(raw) % 4)
            if comment:
                body += ng_option(1, comment.encode("utf-8")[:2000]) + end
            f.write(ng_block(6, body))
    own(path)


orig_save_items = ps.save_items


def save_items7(path, items):
    """Like v5's save_items, plus pcapng, and packet comments in the text formats."""
    ext = os.path.splitext(path)[1].lower()
    if ext == ".pcapng":
        write_pcapng(path, [(ts, raw, p.get("comment")) for ts, raw, p in items])
        return "pcap"
    if ext in (".csv", ".json", ".txt"):
        items = [(ts, raw, dict(p, info=p["info"] + (f" [note: {p['comment']}]" if p.get("comment") else "")))
                 for ts, raw, p in items]
    return orig_save_items(path, items)


def properties_text(meta, items):
    L = []

    def sec(title):
        L.extend(["", title.upper()])

    if meta:
        sec("File")
        L += [f"  Name: {meta['file']}", f"  Size: {meta['size']:,} bytes", f"  SHA-256: {meta['sha256']}",
              f"  Format: {meta['format']}"]
        made = [(k, meta[key]) for k, key in (("Application", "app"), ("Operating system", "os"),
                                              ("Hardware", "hardware")) if meta[key]]
        if made:
            sec("Captured with")
            L += [f"  {k}: {v}" for k, v in made]
        sec("Interfaces")
        for i, f in enumerate(meta["ifaces"]):
            L.append(f"  #{i}  {f['name'] or '(unnamed)'}: {LINK_NAMES.get(f['link'], 'link type ' + str(f['link']))}, "
                     f"snaplen {f['snaplen']:,}, {f['res'] * 1e6:g} µs per tick"
                     + (f"  ({f['desc']})" if f["desc"] else ""))
        if meta["names"]:
            L.append(f"  Name resolution records: {meta['names']}")
        if meta["truncated"]:
            L.append(f"  Only the first {MAXP:,} packets were loaded.")
    else:
        sec("Capture")
        L.append("  A live capture made by PortScope (not loaded from a file).")
    sec("Packets")
    if not items:
        L.append("  (none yet)")
    else:
        ts = [it[0] for it in items]
        dur = ts[-1] - ts[0]
        fmt = "%Y-%m-%d %H:%M:%S"
        L += [f"  Count: {len(items):,}", f"  Bytes: {sum(len(it[1]) for it in items):,}",
              f"  First: {time.strftime(fmt, time.localtime(ts[0]))}",
              f"  Last: {time.strftime(fmt, time.localtime(ts[-1]))}",
              f"  Duration: {dur:.2f} s  ({len(items) / max(dur, 0.001):.1f} packets/sec)",
              "  Types: " + ", ".join(f"{k} {n:,}" for k, n in Counter(it[2]["kind"] for it in items).most_common()),
              "  Busiest addresses: " + ", ".join(
                  f"{a} ({n:,})" for a, n in Counter(a for it in items
                                                     for a in (it[2]["src"], it[2]["dst"])).most_common(3)),
              f"  Packet comments: {sum(1 for it in items if it[2].get('comment'))}"]
    return "\n".join(L).strip()


def ask_format(parent, default=".pcap"):
    win = tk.Toplevel(parent)
    win.title("Save as...")
    win.configure(bg=BG)
    win.transient(parent.winfo_toplevel())
    var, result = tk.StringVar(value=default), []
    tk.Label(win, text="Pick a format", bg=BG, fg=ACCENT, font=("TkDefaultFont", 12, "bold")).pack(
        anchor="w", padx=18, pady=(16, 6))
    for ext, name, desc in FORMATS:
        tk.Radiobutton(win, text=f"{name}  ({ext})  -  {desc}", variable=var, value=ext, bg=BG, fg=FG,
                       selectcolor=PANEL, activebackground=BG, activeforeground=FG, highlightthickness=0,
                       anchor="w").pack(fill="x", padx=18, pady=3)

    def ok():
        result.append(var.get())
        win.destroy()

    row = tk.Frame(win, bg=BG)
    row.pack(fill="x", padx=18, pady=14)
    button(row, "Continue", ok).pack(side="right")
    button(row, "Cancel", win.destroy, PANEL, FG).pack(side="right", padx=8)
    try:
        win.wait_visibility()
        win.grab_set()
    except tk.TclError:
        pass
    win.wait_window()
    return result[0] if result else None


# ---------------------------------------------------------------- information gathering helpers
OUI = {"B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi",
       "00:0C:29": "VMware", "00:50:56": "VMware", "08:00:27": "VirtualBox", "00:15:5D": "Microsoft Hyper-V",
       "00:03:93": "Apple", "00:0A:95": "Apple", "00:1C:B3": "Apple", "3C:22:FB": "Apple", "F0:18:98": "Apple",
       "3C:5A:B4": "Google", "F4:F5:D8": "Google", "00:1B:21": "Intel", "00:00:0C": "Cisco",
       "24:0A:C4": "Espressif (ESP32/ESP8266 gadget)", "30:AE:A4": "Espressif (ESP32/ESP8266 gadget)",
       "A4:CF:12": "Espressif (ESP32/ESP8266 gadget)", "00:09:5B": "Netgear", "00:0E:58": "Sonos"}
HTTP_PORTS = {80, 8000, 8008, 8080, 8081, 8888, 3000, 5000, 9000}
TLS_PORTS = {443, 465, 636, 853, 993, 995, 8443, 9443}
SEC_HEADERS = ("strict-transport-security", "content-security-policy", "x-frame-options",
               "x-content-type-options", "referrer-policy", "permissions-policy")


def is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def ping_host(host):
    """Returns (milliseconds, ttl); either may be None if the ping tool is missing or nobody answers."""
    try:
        out = subprocess.run(["ping", "-c", "1", "-W", "1", host], capture_output=True, text=True, timeout=4).stdout
    except (OSError, subprocess.SubprocessError):
        return None, None
    t, ttl = re.search(r"time[=<]([\d.]+)", out), re.search(r"ttl=(\d+)", out, re.I)
    return (float(t.group(1)) if t else None), (int(ttl.group(1)) if ttl else None)


def arp_lookup(host):
    try:
        with open("/proc/net/arp") as f:
            for ln in f.readlines()[1:]:
                p = ln.split()
                if len(p) >= 4 and p[0] == host and p[3] != "00:00:00:00:00:00":
                    return p[3]
    except OSError:
        pass
    return ""


def vendor_of(mac):
    if int(mac[:2], 16) & 2:
        return "randomized private address (phones do this on purpose)"
    return OUI.get(mac[:8].upper(), "")


def cert_summary(host, port, name=None, timeout=3.0):
    """TLS details. Certificate fields are only readable when the certificate is trusted."""
    info = {"ok": False, "trusted": False, "why": "", "version": "", "cipher": "", "fp": "", "subject": "",
            "issuer": "", "days": None, "sans": []}

    def handshake(ctx):
        with socket.create_connection((host, port), timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=name or host) as s:
                return s.getpeercert(), s.getpeercert(True), s.version(), s.cipher()

    cert = None
    try:
        cert, der, ver, ciph = handshake(ssl.create_default_context())
        info["trusted"] = True
    except ssl.SSLCertVerificationError as e:
        info["why"] = e.verify_message or str(e)
    except (ssl.SSLError, OSError) as e:
        info["why"] = str(e)
        return info
    if not info["trusted"]:
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        try:
            cert, der, ver, ciph = handshake(ctx)
        except (ssl.SSLError, OSError) as e:
            info["why"] += f" / {e}"
            return info
    info.update(ok=True, version=ver or "", cipher=ciph[0] if ciph else "",
                fp=hashlib.sha256(der).hexdigest() if der else "")
    if cert:
        flat = lambda t: {k: v for rdn in t for k, v in rdn}
        subj, iss = flat(cert.get("subject", ())), flat(cert.get("issuer", ()))
        info["subject"] = subj.get("commonName", "")
        info["issuer"] = iss.get("organizationName") or iss.get("commonName", "")
        info["sans"] = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:8]
        try:
            info["days"] = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
        except (KeyError, ValueError):
            pass
    return info


def http_get(host, port, name=None, tls=False, timeout=3.0):
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", "/", headers={"Host": name or host, "User-Agent": "PortScope", "Connection": "close"})
        r = conn.getresponse()
        body = r.read(4096).decode("utf-8", "replace")
        m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        return {"status": f"{r.status} {r.reason}", "headers": {k.lower(): v for k, v in r.getheaders()},
                "title": " ".join(m.group(1).split())[:80] if m else ""}
    except (OSError, http.client.HTTPException) as e:
        return {"error": str(e) or e.__class__.__name__}
    finally:
        conn.close()


def web_summary(h):
    hd, title = h["headers"], h["title"]
    short = f"HTTP {h['status'][:3]}" + (f" · {hd['server']}" if hd.get("server") else "")
    short += f' · "{title}"' if title else ""
    lines = [f"Status: {h['status']}"]
    for key, label in (("server", "Server"), ("x-powered-by", "Powered by"), ("location", "Redirects to"),
                       ("content-type", "Content type")):
        if hd.get(key):
            lines.append(f"{label}: {hd[key]}")
    if title:
        lines.append(f"Page title: {title}")
    return short, "\n".join(lines)


def cert_lines(c):
    lines = [f"Protocol: {c['version']}   Cipher: {c['cipher']}"]
    if c["trusted"]:
        lines.append(f"Certificate: trusted. Issued to {c['subject'] or '?'} by {c['issuer'] or '?'}.")
        if c["days"] is not None:
            lines.append(f"Expires in {c['days']} day(s).")
        if c["sans"]:
            lines.append("Also valid for: " + ", ".join(c["sans"]))
    else:
        lines.append(f"Certificate: NOT trusted ({c['why']}). Common for home gadgets with self-signed certificates.")
    lines.append(f"Fingerprint (SHA-256): {c['fp']}")
    return lines


def grab_banner(host, port, name=None, timeout=2.0):
    """Returns (short, long) text about what answers on an open port. Like a tiny nmap -sV."""
    if port in TLS_PORTS:
        c = cert_summary(host, port, name, timeout)
        if not c["ok"]:
            return "", f"TLS handshake failed: {c['why']}"
        short = f"{c['version']}, " + (f"trusted cert for {c['subject']}" if c["trusted"] else "untrusted or self-signed cert")
        lines = cert_lines(c)
        if port in (443, 8443, 9443):
            h = http_get(host, port, name, True, timeout)
            if "error" not in h:
                s2, l2 = web_summary(h)
                short += " · " + s2
                lines += ["", l2]
        return short, "\n".join(lines)
    if port in HTTP_PORTS:
        h = http_get(host, port, name, False, timeout)
        if "error" in h:
            return "", f"Web probe failed: {h['error']}"
        return web_summary(h)
    try:  # many services (SSH, FTP, SMTP...) introduce themselves
        with socket.create_connection((host, port), timeout) as s:
            s.settimeout(timeout)
            data = s.recv(512)
    except socket.timeout:
        return "", "Connected, but it waited for me to speak first (no banner)."
    except OSError as e:
        return "", f"No answer: {e}"
    if not data.strip():
        return "", "Connected, but it said nothing."
    first = printable(data).strip().splitlines()[0][:80]
    return first, f"The service greeted me with:\n{printable(data).strip()[:300]}"


def profile_host(host, ports, name=""):
    rtt, ttl = ping_host(host)
    mac = arp_lookup(host)
    vendor = vendor_of(mac) if mac else ""
    p = {"short": "", "banners": {}}
    L = [f"Address: {host}" + (f"  ({name})" if name and name != "-" else "")]
    if rtt is not None or ttl:
        line1 = f"Ping: {rtt:.1f} ms" if rtt is not None else "Ping: answered"
        if ttl:
            start = next((s for s in (64, 128, 255) if ttl <= s), 255)
            fam = {64: "Linux / macOS / iOS / Android", 128: "Windows", 255: "network gear (router, switch, printer)"}[start]
            p["short"] = {64: "Unix-like", 128: "Windows", 255: "network gear"}[start]
            line1 += f", TTL {ttl}: probably {fam}, about {start - ttl} hop(s) away"
        L.append(line1)
    else:
        L.append("Ping: no reply (or the ping tool is missing: sudo apt install iputils-ping)")
    L.append((f"MAC: {mac}" + (f"  ({vendor})" if vendor else "")) if mac
             else "MAC: not visible (only devices on your own network segment show one)")
    for port in ports[:6]:
        short, long = grab_banner(host, port, None, 1.5)
        if short or long:
            p["banners"][port] = (short, long)
            L.append(f"Port {port}: {short or long.splitlines()[0]}")
    p["text"] = "\n".join(L)
    return p


QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}
DNS_NAMES = {v: k for k, v in QTYPES.items()}


def resolver():
    try:
        with open("/etc/resolv.conf") as f:
            for ln in f:
                p = ln.split()
                if len(p) >= 2 and p[0] == "nameserver" and ":" not in p[1]:
                    return p[1]
    except OSError:
        pass
    return "8.8.8.8"


def dns_name_at(msg, pos):
    labels, jumped, end = [], False, pos
    for _ in range(40):
        ln = msg[pos]
        if ln == 0:
            pos += 1
            break
        if ln & 0xC0 == 0xC0:  # a pointer back to an earlier name
            if not jumped:
                end = pos + 2
            jumped, pos = True, ((ln & 0x3F) << 8) | msg[pos + 1]
            continue
        labels.append(msg[pos + 1:pos + 1 + ln].decode("ascii", "replace"))
        pos += 1 + ln
    else:
        raise ValueError("bad DNS name")
    return ".".join(labels), (end if jumped else pos)


def dns_query(name, qtype, server, timeout=2.5):
    """Ask a DNS server directly over UDP. Returns (response_code, [(type, ttl, text)])."""
    qid = random.randrange(65536)
    q = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(x)]) + x.encode("idna") for x in name.rstrip(".").split(".")) + b"\0"
    q += struct.pack("!HH", qtype, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(q, (server, 53))
        while True:
            msg, _ = s.recvfrom(4096)
            if msg[:2] == struct.pack("!H", qid):
                break
    finally:
        s.close()
    flags, qd, an = struct.unpack("!HHH", msg[2:8])
    pos = 12
    for _ in range(qd):
        _, pos = dns_name_at(msg, pos)
        pos += 4
    out = []
    for _ in range(an):
        _, pos = dns_name_at(msg, pos)
        rtype, _, ttl, rdlen = struct.unpack("!HHIH", msg[pos:pos + 10])
        pos += 10
        rd = msg[pos:pos + rdlen]
        if rtype == 1 and rdlen == 4:
            txt = socket.inet_ntoa(rd)
        elif rtype == 28 and rdlen == 16:
            txt = str(ipaddress.IPv6Address(rd))
        elif rtype in (2, 5):
            txt = dns_name_at(msg, pos)[0]
        elif rtype == 15:
            txt = f"priority {struct.unpack('!H', rd[:2])[0]}: {dns_name_at(msg, pos + 2)[0]}"
        elif rtype == 16:
            parts, i = [], 0
            while i < len(rd):
                parts.append(rd[i + 1:i + 1 + rd[i]].decode("utf-8", "replace"))
                i += 1 + rd[i]
            txt = "".join(parts)
        else:
            txt = rd.hex()[:40]
        out.append((DNS_NAMES.get(rtype, str(rtype)), ttl, txt))
        pos += rdlen
    return flags & 15, out


def whois_query(server, query, timeout=6.0):
    with socket.create_connection((server, 43), timeout) as s:
        s.sendall(query.encode() + b"\r\n")
        data = b""
        while len(data) < 60000:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    return data.decode("utf-8", "replace")


def whois(target):
    server = "whois.iana.org"
    text = whois_query(server, target)
    for _ in range(3):  # follow referrals to the server that really knows
        m = re.search(r"^(?:refer|whois|registrar whois server):\s*(\S+)", text, re.I | re.M)
        if not m or m.group(1).lower() == server:
            break
        server = m.group(1).lower()
        text = whois_query(server, target)
    return server, text


# ---------------------------------------------------------------- Scan ports: banner grabbing
class ScanTab7(ps.ScanTab):
    def __init__(self, parent, mascot, prog):
        self.banners = {}
        super().__init__(parent, mascot, prog)
        foot = self.pack_slaves()[-1]
        self.tree.column("service", width=380)
        self.grab = tk.BooleanVar(value=True)
        opt = tk.Frame(self, bg=BG)
        opt.pack(fill="x", pady=(0, 2), before=self.bar)
        check(opt, "Read service banners after the scan (like nmap -sV)", self.grab).pack(side="left")
        self.detail = tk.Text(self, height=6, bg=PANEL, fg=FG, bd=0, highlightthickness=0, wrap="word",
                              font=("TkFixedFont", 9), state="disabled", padx=8, pady=6)
        self.detail.pack(fill="x", before=foot)

    def show_detail(self, text):
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("end", text)
        self.detail.configure(state="disabled")

    def explain(self, _=None):
        super().explain(_)
        sel = self.tree.selection()
        if sel:
            self.show_detail(self.banners.get(sel[0], "No banner read for this one (yet). "
                                                       "Tick the banner box and scan again."))

    def finish(self):
        super().finish()
        if self.grab.get() and not self.stop.is_set() and self.tree.get_children():
            rows = [(i, self.tree.set(i, "host"), int(self.tree.set(i, "port"))) for i in self.tree.get_children()]
            name = self.t_text if re.search(r"[a-z]", self.t_text) else None
            self.banners.clear()
            q = queue.Queue()
            threading.Thread(target=self.read_banners, args=(rows, name, q), daemon=True).start()
            self.mascot.say(line("banner"), "scan", 6)
            self.after(200, self.poll_banners, q)

    def read_banners(self, rows, name, q):
        def one(row):
            iid, host, port = row
            q.put((iid,) + grab_banner(host, port, name))

        with ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(one, rows))
        q.put(None)

    def poll_banners(self, q):
        done, n = False, 0
        try:
            while True:
                item = q.get_nowait()
                if item is None:
                    done = True
                    break
                iid, short, long = item
                if not self.tree.exists(iid):
                    continue
                self.banners[iid] = long
                if short:
                    base = self.tree.set(iid, "service").split(" · ")[0]
                    self.tree.set(iid, "service", f"{base} · {short}")
                n += 1
        except queue.Empty:
            pass
        if n:
            self.prog.add("banners", n)
            self.prog.gain(min(n, 5))
        if done:
            self.mascot.say("Banners read! Click a row to see everything a service told me.", "happy", 8)
        else:
            self.after(300, self.poll_banners, q)


# ---------------------------------------------------------------- Find devices: profiling
class DevicesTab7(ps.DevicesTab):
    def __init__(self, parent, mascot, prog, on_scan):
        self.profiles = {}
        super().__init__(parent, mascot, prog, on_scan)
        self.tree.column("guess", width=270)
        box = tk.Frame(self, bg=BG)
        box.pack(fill="x", pady=(8, 0))
        row = tk.Frame(box, bg=BG)
        row.pack(fill="x")
        self.auto = tk.BooleanVar(value=True)
        check(row, "Profile every device after the scan (ping, TTL, MAC, service banners)", self.auto).pack(side="left")
        button(row, "Profile selected", self.profile_selected, PANEL, FG,
               tip="Gather ping, TTL, MAC and banners for the selected device").pack(side="right")
        self.detail = tk.Text(box, height=8, bg=PANEL, fg=FG, bd=0, highlightthickness=0, wrap="word",
                              font=("TkFixedFont", 9), state="disabled", padx=8, pady=6)
        self.detail.pack(fill="x", pady=(6, 0))
        self.show_detail("Select a device and press 'Profile selected', or leave the box ticked to profile "
                         "everyone after each scan.")

    def show_detail(self, text):
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("end", text)
        self.detail.configure(state="disabled")

    def poll(self):
        was = self.running
        super().poll()
        if was and not self.running and self.found and self.auto.get():
            self.profile_rows(list(self.tree.get_children()))

    def on_select(self, _=None):
        super().on_select(_)
        sel = self.tree.selection()
        if sel:
            self.show_detail(self.profiles.get(sel[0], "Press 'Profile selected' to gather more about this device."))

    def profile_selected(self):
        sel = self.tree.selection()
        if sel:
            self.profile_rows([sel[0]])
        else:
            self.mascot.say("Pick a device first! I can't profile thin air.", "idle", 5)

    def profile_rows(self, iids):
        jobs = [(i, [int(x) for x in self.tree.set(i, "ports").split(", ") if x.isdigit()],
                 self.tree.set(i, "name")) for i in iids]
        q = queue.Queue()
        self.mascot.say(line("profile", n=len(jobs)), "scan", 6)
        threading.Thread(target=self.run_profiles, args=(jobs, q), daemon=True).start()
        self.after(300, self.poll_profiles, q, [0])

    def run_profiles(self, jobs, q):
        def one(job):
            iid, ports, name = job
            q.put((iid, profile_host(iid, ports, name)))

        with ThreadPoolExecutor(max_workers=6) as ex:
            list(ex.map(one, jobs))
        q.put(None)

    def poll_profiles(self, q, count):
        done = False
        try:
            while True:
                item = q.get_nowait()
                if item is None:
                    done = True
                    break
                iid, prof = item
                if not self.tree.exists(iid):
                    continue
                self.profiles[iid] = prof["text"]
                if prof["short"]:
                    base = self.tree.set(iid, "guess").split(" · ")[0]
                    self.tree.set(iid, "guess", f"{base} · {prof['short']}")
                count[0] += 1
                self.prog.add("profiles")
                if count[0] <= 15:
                    self.prog.gain(3)
                if self.tree.selection() == (iid,):
                    self.show_detail(prof["text"])
        except queue.Empty:
            pass
        if done:
            self.mascot.say(f"Profiled {count[0]} device(s)! Click one to read its file.", "happy", 8)
        else:
            self.after(300, self.poll_profiles, q, count)


# ---------------------------------------------------------------- Watch traffic: pcapng, comments, properties
class TrafficTab7(p6.TrafficTab6):
    def __init__(self, parent, mascot, prog, cap):
        self.meta, self._loaded = None, None
        super().__init__(parent, mascot, prog, cap)
        self.menu.add_command(label="Add / edit comment...", command=self.comment_packet)
        button(self.fav_mb.master, "Properties", self.properties, PANEL, FG,
               tip="File details: hash, format, interfaces and packet stats").pack(side="right")

    def reset_capture(self):
        self.meta = None
        super().reset_capture()

    def add_row(self, item):
        ts, _, p = item
        note = f"   [note: {p['comment']}]" if p.get("comment") else ""
        self.tree.insert("", "end", iid=str(p["no"]), tags=(p["kind"],),
                         values=(p["no"], f"{ts - self.cap.t0:.6f}", p["src"], p["dst"], p["kind"],
                                 p["size"], p["info"] + note))

    # ---- reading
    def load_into(self, cap, path):
        recs, meta = read_records(path)
        for ts, link, raw, comment in recs:
            eth = to_ethernet7(raw, link)
            pkt = parse_packet(eth) if eth else None
            if pkt:
                if comment:
                    pkt["comment"] = comment
                cap.add(ts, eth, pkt)
        if not cap.pkts:
            raise ValueError("No packets I understand in that file (unsupported link type?).")
        self._loaded = meta

    def open_file(self):
        self._loaded = None
        super().open_file()
        if self._loaded:
            self.meta = self._loaded
            if self.meta["format"].startswith("pcapng"):
                self.prog.add("ng_opens")
                self.mascot.say("pcapng opened! That's the modern format. Right-click packets to add comments.",
                                "happy", 9)

    # ---- writing
    def shown_items(self):
        items = self.cap.pkts
        if self.only.get() and self.fn:
            items = [it for it in items if self.fn(it[2])]
        return items

    def save_as(self):
        items = self.shown_items()
        if not items:
            messagebox.showinfo("Nothing to save", "Capture some packets first, or open a file.")
            return
        default = ".pcapng" if self.meta and self.meta["format"].startswith("pcapng") else ".pcap"
        ext = ask_format(self, default)
        if not ext:
            return
        name = next(n for e, n, _ in FORMATS if e == ext)
        path = filedialog.asksaveasfilename(title="Save as...", defaultextension=ext,
                                            filetypes=[(f"{name} ({ext})", f"*{ext}")], initialfile="capture" + ext)
        if path:
            if not os.path.splitext(path)[1]:
                path += ext
            self.finish_save(path, items)

    def finish_save(self, path, items):
        super().finish_save(path, items)
        if path.lower().endswith(".pcapng") and self.msg.get().startswith("Saved"):
            self.prog.add("ng_saves")
            self.prog.gain(10)
            self.mascot.say(line("ng_save"), "happy", 8, prio=True)

    # ---- comments and properties
    def comment_packet(self):
        pkt = self.menu_pkt
        if pkt is None:
            sel = self.tree.selection()
            item = self.cap.by_no.get(int(sel[0])) if sel else None
            pkt = item[2] if item else None
        if pkt is None:
            self.mascot.say("Click a packet first, then add a note to it.", "idle", 5)
            return
        text = simpledialog.askstring("Packet comment", f"Note for packet {pkt['no']}  (leave empty to remove it):",
                                      initialvalue=pkt.get("comment", ""), parent=self)
        if text is None:
            return
        text, had = text.strip(), bool(pkt.get("comment"))
        if text:
            pkt["comment"] = text
        else:
            pkt.pop("comment", None)
        iid = str(pkt["no"])
        if self.tree.exists(iid):
            self.tree.set(iid, "info", pkt["info"] + (f"   [note: {text}]" if text else ""))
        if text and not had:
            self.prog.add("comments")
            self.prog.gain(2)
            self.mascot.say(line("comment"), "happy", 6)

    def properties(self):
        win = tk.Toplevel(self)
        win.title("Capture properties")
        win.configure(bg=BG)
        win.geometry("640x460")
        box = tk.Text(win, bg=PANEL, fg=FG, bd=0, highlightthickness=0, wrap="word", font=("TkFixedFont", 10),
                      padx=12, pady=10)
        box.insert("end", properties_text(self.meta, self.cap.pkts))
        box.configure(state="disabled")
        box.pack(fill="both", expand=True, padx=10, pady=(10, 4))
        button(win, "Close", win.destroy, PANEL, FG).pack(pady=(0, 10))
        self.prog.add("props")
        self.prog.gain(1)


# ---------------------------------------------------------------- Recon tab
def clean_target(text):
    """Accepts a name, an address or a pasted URL. Returns (host, port_or_None)."""
    t = text.strip()
    t = re.sub(r"^[a-z][a-z0-9+.-]*://", "", t, flags=re.I).split("/")[0].split("?")[0].split("#")[0]
    t = t.rsplit("@", 1)[-1]
    if t.startswith("["):  # [ipv6]:port
        host, _, rest = t[1:].partition("]")
        return host, int(rest[1:]) if rest[1:].isdigit() else None
    if t.count(":") == 1:
        host, _, port = t.partition(":")
        return host, int(port) if port.isdigit() else None
    return t, None


def recon_dns(host, port):
    yield "h", "DNS: what the name system says"
    if is_ip(host):
        try:
            name, _, _ = socket.gethostbyaddr(host)
            yield "t", f"Reverse lookup: {host} is called {name}"
        except (OSError, UnicodeError):
            yield "t", f"Reverse lookup: {host} has no public name."
        return
    server = resolver()
    yield "t", f"Asking {server} directly..."
    found = False
    for label, code in QTYPES.items():
        try:
            rcode, answers = dns_query(host, code, server)
        except (OSError, ValueError, struct.error, IndexError, UnicodeError) as e:
            yield "t", f"  {label}: no answer ({e.__class__.__name__})"
            continue
        if rcode == 3:
            yield "t", "  That name does not exist (NXDOMAIN)."
            return
        for kind, ttl, txt in answers:
            found = True
            yield "t", f"  {kind:<6} {txt}   (cached up to {ttl}s)"
    if not found:
        yield "t", "  No records found."


def recon_web(host, port):
    yield "h", "Web: what the site's front door shows"
    tries = [(port, port in TLS_PORTS)] if port else [(80, False), (443, True)]
    for pt, tls in tries:
        h = http_get(host, pt, None, tls)
        scheme = "https" if tls else "http"
        if "error" in h:
            yield "t", f"{scheme}://{host}:{pt}  no answer ({h['error']})"
            continue
        short, long = web_summary(h)
        yield "t", f"{scheme}://{host}:{pt}  {short}"
        yield "t", "\n".join("  " + ln for ln in long.splitlines())
        missing = [k for k in SEC_HEADERS if k not in h["headers"]]
        if tls or len(missing) < len(SEC_HEADERS):
            yield "t", ("  Security headers missing: " + ", ".join(missing)) if missing else \
                "  All the common security headers are present. Nice!"


def recon_tls(host, port):
    yield "h", "TLS: the padlock details"
    c = cert_summary(host, port or 443)
    if not c["ok"]:
        yield "t", f"Couldn't make a secure connection: {c['why'] or 'no answer'}"
        return
    for ln in cert_lines(c):
        yield "t", ln


def recon_whois(host, port):
    yield "h", "Whois: who registered it"
    if is_ip(host) and ipaddress.ip_address(host).is_private:
        yield "t", "That's a private address (it only exists inside a home or office network), so there is no whois."
        return
    server, text = whois(host)
    yield "t", f"(answered by {server})"
    rows = [ln.rstrip() for ln in text.splitlines() if ln.strip() and not ln.startswith(("%", "#", ">>>"))]
    yield "t", "\n".join(rows[:45]) + (f"\n... {len(rows) - 45} more lines" if len(rows) > 45 else "")


def recon_trace(host, port):
    yield "h", "Trace route: the hops between here and there"
    for cmd in (["traceroute", "-n", "-w", "1", "-m", "20", host], ["tracepath", "-n", host]):
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        except OSError:
            continue
        end = time.time() + 75
        for ln in proc.stdout:
            yield "t", ln.rstrip()
            if time.time() > end:
                proc.kill()
                yield "t", "(stopped after 75 seconds)"
                break
        proc.wait()
        return
    yield "t", "No trace tool found. Install one with:  pkg install traceroute   (Termux)   or   sudo apt install traceroute"


class ReconTab(tk.Frame):
    TOOLS = [("DNS", recon_dns, "Look up the name's records"), ("Web", recon_web, "Peek at its web server"),
             ("TLS", recon_tls, "Read its certificate"), ("Whois", recon_whois, "See who registered it"),
             ("Trace route", recon_trace, "List the hops to get there (slow)")]

    def __init__(self, parent, mascot, prog):
        super().__init__(parent, bg=BG)
        self.mascot, self.prog, self.q, self.busy = mascot, prog, queue.Queue(), False
        tk.Label(self, text="Recon: learn what's publicly known about a name or address", bg=BG, fg=ACCENT,
                 font=("TkDefaultFont", 12, "bold")).pack(anchor="w", pady=(10, 0))
        tk.Label(self, text="Only look into things you own or have permission to test. DNS, whois and web "
                            "pages are public information.", bg=BG, fg=DIM).pack(anchor="w")
        top = tk.Frame(self, bg=BG)
        top.pack(fill="x", pady=8)
        self.target = tk.StringVar(value="example.com")
        e = tk.Entry(top, textvariable=self.target, bg=PANEL, fg=FG, insertbackground=FG, relief="flat",
                     font=("TkDefaultFont", 12))
        e.pack(side="left", fill="x", expand=True, ipady=5, padx=(0, 8))
        e.bind("<Return>", lambda _: self.run(self.TOOLS[:4]))
        self.btns = [button(top, "Everything", lambda: self.run(self.TOOLS[:4]),
                            tip="DNS, web, TLS and whois in one go")]
        for name, fn, tip in self.TOOLS:
            self.btns.append(button(top, name, lambda t=(name, fn, tip): self.run([t]), PANEL, FG, tip=tip))
        for b in self.btns:
            b.pack(side="left", padx=3)
        self.out = tk.Text(self, bg=PANEL, fg=FG, bd=0, highlightthickness=0, wrap="word", padx=10, pady=8,
                           font=("TkFixedFont", 10), state="disabled")
        self.out.tag_configure("h", foreground=ACCENT, font=("TkFixedFont", 10, "bold"), spacing1=8)
        sb = ttk.Scrollbar(self, orient="vertical", command=self.out.yview)
        self.out.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.out.pack(fill="both", expand=True)
        self.show("t", "Type a domain (example.com) or an address, then press Everything.")

    def show(self, tag, text):
        self.out.configure(state="normal")
        self.out.insert("end", text + "\n", tag)
        self.out.see("end")
        self.out.configure(state="disabled")

    def run(self, tools):
        if self.busy:
            return
        host, port = clean_target(self.target.get())
        if not host:
            self.mascot.say("Give me a name or address to look into first!", "idle", 5)
            return
        self.busy = True
        for b in self.btns:
            b.configure(state="disabled")
        self.out.configure(state="normal")
        self.out.delete("1.0", "end")
        self.out.configure(state="disabled")
        self.mascot.say(line("recon"), "scan", 6)
        threading.Thread(target=self.work, args=(host, port, tools), daemon=True).start()
        self.after(150, self.poll)

    def work(self, host, port, tools):
        for name, fn, _ in tools:
            try:
                for item in fn(host, port):
                    self.q.put(item)
            except Exception as e:  # a lookup must never crash the app
                self.q.put(("t", f"{name} failed: {e.__class__.__name__}: {e}"))
            self.q.put(("count", name))
        self.q.put(None)

    def poll(self):
        done = False
        try:
            while True:
                item = self.q.get_nowait()
                if item is None:
                    done = True
                    break
                tag, text = item
                if tag == "count":
                    self.prog.add("traces" if text == "Trace route" else "lookups")
                    self.prog.gain(3)
                else:
                    self.show(tag, text)
        except queue.Empty:
            pass
        if done:
            self.busy = False
            for b in self.btns:
                b.configure(state="normal")
            self.mascot.say(line("recon_done"), "happy", 8)
        else:
            self.after(150, self.poll)


# ---------------------------------------------------------------- the window
class App7(ps.App):
    """PortScope 5's window, plus the Recon tab. PortScope 6's main() then adds Bluetooth and Missions."""

    def __init__(self, root):
        super().__init__(root)
        self.recon = ReconTab(self.nb, self.mascot, self.prog)
        self.nb.add(self.recon, text="  Recon  ")
        root.after(100, lambda: root.title("PortScope 7"))
        root.after(400, lambda: self.mascot.say(
            "PortScope 7! New: Recon tab, pcapng with comments, banners and device profiles.", "happy", 10, prio=True))


def main():
    ps.save_items = save_items7  # v5's save routine now understands pcapng and comments
    ps.ScanTab, ps.DevicesTab, ps.App = ScanTab7, DevicesTab7, App7
    p6.TrafficTab6 = TrafficTab7  # v6's main() builds the traffic tab from this name
    p6.main()


if __name__ == "__main__":
    main()
