#!/usr/bin/env python3
"""PortScope 6: builds on PortScope 5 and adds a Bluetooth LE sniffer tab, missions, packet replay,
filter favorites and Rusty's wardrobe.

Needs portscope5.py in the same folder.   Run:  python3 portscope6.py
For packet and Bluetooth capture:  sudo -E python3 portscope6.py
Only scan or watch networks and devices you own or have permission to test.
"""
import csv
import json
import math
import os
import queue
import random
import socket
import struct
import threading
import time
import tkinter as tk
from collections import deque
from tkinter import filedialog, messagebox, simpledialog, ttk

try:
    import portscope5 as ps
    from portscope5 import *  # reuse everything from v5
except ImportError:
    raise SystemExit("PortScope 6 builds on PortScope 5. Put portscope5.py in the same folder as this file.")

# ---------------------------------------------------------------- extend v5's data in place
ps.BADGES.extend([
    ("blenew", "Bluetooth Beginner", "Spot 5 Bluetooth devices", "bronze", "ble_devices", 5),
    ("airwaves", "Airwave Surfer", "Spot 50 Bluetooth devices", "silver", "ble_devices", 50),
    ("beacon", "Beacon Hunter", "Find a beacon (iBeacon or Eddystone)", "silver", "beacons", 1),
    ("heart", "Heartbeat Spotter", "Find a heart-rate device", "bronze", "hr_devices", 1),
    ("blesave", "Radio Archivist", "Save 3 Bluetooth captures", "bronze", "ble_saves", 3),
    ("timetrav", "Time Traveler", "Replay 5 captures", "bronze", "replays", 5),
    ("curator", "Filter Curator", "Save 5 favorite filters", "bronze", "fav_saved", 5),
    ("agent", "Rookie Agent", "Finish 3 missions", "bronze", "missions_done", 3),
    ("foxagent", "Fox Agent", "Finish all 8 missions", "gold", "missions_done", 8),
    ("fashion", "Fashion Fox", "Change Rusty's outfit 10 times", "bronze", "outfits", 10),
])
ps.BY_STAT.clear()
for _b in ps.BADGES:
    ps.BY_STAT.setdefault(_b[4], []).append(_b)
ps.DAILY.extend([
    ("ble10", "Spot 10 Bluetooth devices", "ble_devices", 10, 40),
    ("replay1", "Replay a capture", "replays", 1, 30),
    ("fav1", "Save a favorite filter", "fav_saved", 1, 30),
])
ps.DAILY_BY_ID.update({d[0]: d for d in ps.DAILY})
ps.QUIZ.extend([
    ("What does BLE stand for?", ["Bluetooth Low Energy", "Big Little Ethernet", "Binary Link Encoder",
                                  "Basic Local Exchange"], 0,
     "BLE is the low-power flavor of Bluetooth used by fitness bands, tags and sensors."),
    ("What is a BLE advertisement?", ["A tiny broadcast saying 'I'm here!'", "A pop-up ad", "A password",
                                      "A video stream"], 0, "Devices shout short packets so nearby scanners can find them."),
    ("Bluetooth is named after...", ["A Viking king", "A blue tooth", "A tech CEO", "A Greek god"], 0,
     "Harald 'Bluetooth' Gormsson united Denmark, and the tech unites devices."),
    ("Why do phones change their Bluetooth address?", ["So they can't be tracked easily", "They get bored",
                                                       "To save battery only", "Because of bugs"], 0,
     "Random private addresses rotate to make tracking harder."),
    ("Which signal is stronger?", ["-50 dBm", "-90 dBm", "They're equal", "It depends on the color"], 0,
     "Closer to zero is stronger, so -50 beats -90."),
])
ps.JOKES.extend([
    "Bluetooth is named after a Viking king. He united tribes. Gadgets united!",
    "Why was the BLE beacon lonely? Nobody ever connected.",
    "I tried to whisper to a Bluetooth gadget. It just kept advertising.",
])
ps.SAY.update({
    "ble_on": ["Bluetooth antennas up! Listening for tiny shouts from gadgets.",
               "Scanning the airwaves. Every gadget is shouting 'I'm here!'"],
    "ble_demo": ["Practice mode! These gadgets are pretend, but the adverts are real-shaped.",
                 "Pretend gadgets incoming! Perfect for learning without any hardware."],
    "ble_first": ["A Bluetooth gadget! It's shouting 'I'm here!' into the air.",
                  "Found one! Click it and I'll take its advert apart."],
    "replay": ["Rewinding the tape! Watch the packets fly.", "Time machine engaged!"],
    "replay_done": ["That's the whole tape! Want to see it faster?", "Replay complete. Popcorn?"],
    "fav": ["Favorite saved! Smart foxes keep good filters handy.", "Bookmarked! Future you says thanks."],
    "wear": ["Ooh, fancy!", "Looking sharp!", "Is it a hat? Is it a crown? It's Rusty!"],
})

# ---------------------------------------------------------------- saved extras (favorites, outfit, missions)
HATS = ["Auto (crown at level 8)", "Top hat", "Wizard hat", "Party hat", "No hat"]
FACES = ["None", "Shades", "Eyepatch", "Monocle"]
NECKS = ["Auto (scarf at level 2)", "Bow tie", "No scarf"]
WARDROBE = {
    "hat": [(HATS[0], None, ""), (HATS[1], lambda p: p.level() >= 3, "level 3"),
            (HATS[2], lambda p: p.level() >= 9, "level 9"),
            (HATS[3], lambda p: p.stats["missions_done"] >= 1, "finish a mission"), (HATS[4], None, "")],
    "face": [(FACES[0], None, ""), (FACES[1], lambda p: p.level() >= 4, "level 4"),
             (FACES[2], lambda p: p.level() >= 10, "level 10"),
             (FACES[3], lambda p: p.level() >= 11, "level 11")],
    "neck": [(NECKS[0], None, ""), (NECKS[1], lambda p: p.level() >= 6, "level 6"), (NECKS[2], None, "")],
}


class Extras:
    FILE = os.path.expanduser("~/.portscope6.json")

    def __init__(self):
        self.data = {
            "favs": [{"name": "Web only", "filter": "web"}, {"name": "DNS lookups", "filter": "dns"},
                     {"name": "Quiet network", "filter": "not arp and not icmp"}],
            "wardrobe": {"hat": HATS[0], "face": FACES[0], "neck": NECKS[0]},
            "missions": {"active": "m1", "done": [], "base": None},
        }
        try:
            with open(self.FILE) as f:
                d = json.load(f)
            for k in self.data:
                if isinstance(d.get(k), type(self.data[k])):
                    self.data[k] = d[k]
        except (OSError, ValueError, TypeError):
            pass
        for slot, default in (("hat", HATS[0]), ("face", FACES[0]), ("neck", NECKS[0])):
            self.data["wardrobe"].setdefault(slot, default)
        for k, v in (("active", None), ("done", []), ("base", None)):
            self.data["missions"].setdefault(k, v)

    def save(self):
        try:
            with open(self.FILE, "w") as f:
                json.dump(self.data, f)
            own(self.FILE)
        except OSError:
            pass


EXTRAS = Extras()


# ---------------------------------------------------------------- Bluetooth LE: parsing
COMPANIES = {0x004C: "Apple", 0x0006: "Microsoft", 0x0075: "Samsung", 0x00E0: "Google", 0x0059: "Nordic Semiconductor",
             0x0087: "Garmin", 0x000D: "Texas Instruments", 0x02E5: "Espressif", 0x038F: "Xiaomi", 0x0499: "Ruuvi",
             0x0171: "Amazon", 0x0157: "Huami", 0xFFFF: "Test ID (not a real company)"}
COMPANY_KIND = {0x004C: "Apple device", 0x0006: "Windows device", 0x0075: "Samsung device", 0x00E0: "Google device",
                0x0087: "Garmin gadget", 0x038F: "Xiaomi gadget", 0x0157: "Fitness band", 0x02E5: "DIY gadget (ESP32)",
                0x0059: "Dev-kit gadget", 0x0499: "Weather tag", 0x0171: "Amazon device"}
UUIDS = {0x1800: "Generic Access", 0x1801: "Generic Attribute", 0x1802: "Immediate Alert", 0x1803: "Link Loss",
         0x1804: "TX Power", 0x1805: "Current Time", 0x1809: "Health Thermometer", 0x180A: "Device Information",
         0x180D: "Heart Rate", 0x180F: "Battery", 0x1810: "Blood Pressure", 0x1812: "Human Interface Device",
         0x1816: "Cycling Speed and Cadence", 0x1818: "Cycling Power", 0x1819: "Location and Navigation",
         0x181A: "Environmental Sensing", 0xFEAA: "Eddystone beacon", 0xFE2C: "Google Fast Pair",
         0xFD6F: "Exposure Notification"}
UUID_KIND = {0x180D: "Heart-rate monitor", 0x1812: "Keyboard / mouse", 0x181A: "Environment sensor",
             0x1816: "Bike sensor", 0x1818: "Bike power meter", 0x1809: "Thermometer",
             0x1810: "Blood-pressure monitor", 0xFE2C: "Fast Pair gadget", 0xFD6F: "Exposure-notification beacon"}
EVT_NAMES = {0: "Connectable", 1: "Directed", 2: "Scannable", 3: "Broadcast only", 4: "Scan response"}
EVT_NOTES = {"Connectable": "Other devices may connect to it.", "Broadcast only": "It only shouts; it can't be connected to.",
             "Scannable": "It answers when asked for more info.", "Scan response": "Extra info sent when a scanner asked.",
             "Directed": "Aimed at one specific device."}
ADDR_NOTES = {"public": "A fixed address from the manufacturer, like a serial number.",
              "random static": "Random, but it stays the same until the device restarts.",
              "random private": "Changes every few minutes so phones can't be followed easily.",
              "random private (anonymous)": "A throwaway address that changes often, for privacy."}
BLE_EXPLAIN = {
    "iBeacon": "iBeacon: a tiny tag that shouts an ID number so apps know they're near a shop display or exhibit.",
    "Eddystone": "Eddystone: Google's beacon format. Some beacons point your phone to a web page!",
    "Heart-rate monitor": "A heart-rate monitor, shouting its service so fitness apps can find it.",
    "Apple device": "Apple gadgets send privacy-friendly messages and change their address often so they can't be tracked.",
    "Windows device": "Windows PCs send little 'nearby sharing' beacons.",
    "Keyboard / mouse": "Keyboards and mice use Bluetooth LE's HID service to talk to computers.",
    "Environment sensor": "Environment sensors share temperature, humidity and air pressure.",
    "Unknown gadget": "No name and no clues. Many gadgets stay anonymous on purpose.",
}
EDDY_EXP = {0: ".com/", 1: ".org/", 2: ".edu/", 3: ".net/", 4: ".info/", 5: ".biz/", 6: ".gov/",
            7: ".com", 8: ".org", 9: ".edu", 10: ".net", 11: ".info", 12: ".biz", 13: ".gov"}
BLE_HELP = ("Bluetooth scanning needs two things: a Bluetooth adapter that Linux can see, and extra permission "
            "(start with: sudo -E python3 portscope6.py).\n\nOn many Chromebooks the Linux container can't see the "
            "built-in Bluetooth. A USB Bluetooth dongle shared with Linux (Settings > Advanced > Developers > Linux > "
            "Manage USB devices) might work.\n\nDetails: ")


def parse_ad(data):
    out, i = [], 0
    while i < len(data):
        ln = data[i]
        if ln == 0 or i + 1 + ln > len(data):
            break
        out.append((data[i + 1], bytes(data[i + 2:i + 1 + ln])))
        i += 1 + ln
    return out


def addr_kind(addr, atype):
    if atype == 0:
        return "public"
    if atype == 1:
        return {3: "random static", 1: "random private", 0: "random private (anonymous)"}.get(
            int(addr[:2], 16) >> 6, "random")
    return f"type {atype}"


def ble_kind(r):
    if r["beacon"]:
        return r["beacon"]
    for u in r["uuids"] + [u for u, _ in r["svc"]]:
        if u in UUID_KIND:
            return UUID_KIND[u]
    if r["company"] in COMPANY_KIND:
        return COMPANY_KIND[r["company"]]
    return "Named gadget" if r["name"] else "Unknown gadget"


def decode_adv(addr, atype, evt, data, rssi):
    r = {"addr": addr, "atype": addr_kind(addr, atype), "evt": EVT_NAMES.get(evt, str(evt)), "rssi": rssi,
         "data": data, "name": "", "uuids": [], "svc": [], "company": None, "mfr": b"", "beacon": "",
         "structs": parse_ad(data)}
    for t, d in r["structs"]:
        if t in (0x08, 0x09):
            r["name"] = d.decode("utf-8", "replace")
        elif t in (0x02, 0x03):
            r["uuids"] += [int.from_bytes(d[i:i + 2], "little") for i in range(0, len(d) - 1, 2)]
        elif t == 0x16 and len(d) >= 2:
            r["svc"].append((int.from_bytes(d[:2], "little"), d[2:]))
        elif t == 0xFF and len(d) >= 2:
            r["company"], r["mfr"] = int.from_bytes(d[:2], "little"), d[2:]
    if r["company"] == 0x004C and r["mfr"][:2] == b"\x02\x15" and len(r["mfr"]) >= 23:
        r["beacon"] = "iBeacon"
    elif 0xFEAA in r["uuids"] or any(u == 0xFEAA for u, _ in r["svc"]):
        r["beacon"] = "Eddystone"
    r["kind"] = ble_kind(r)
    return r


def parse_adv_report(pkt):
    """Turn a raw HCI event (starting with the 0x04 type byte) into a list of advert dicts."""
    out = []
    if len(pkt) < 6 or pkt[0] != 4 or pkt[1] != 0x3E:
        return out
    params = pkt[3:3 + pkt[2]]
    if len(params) < 2 or params[0] != 0x02:
        return out
    pos = 2
    for _ in range(params[1]):
        if pos + 10 > len(params):
            break
        evt, atype, ln = params[pos], params[pos + 1], params[pos + 8]
        if pos + 10 + ln > len(params):
            break
        addr = ":".join(f"{b:02X}" for b in params[pos + 2:pos + 8][::-1])
        rssi = params[pos + 9 + ln]
        out.append(decode_adv(addr, atype, evt, bytes(params[pos + 9:pos + 9 + ln]),
                              rssi - 256 if rssi > 127 else rssi))
        pos += 10 + ln
    return out


def est_dist(rssi, cal=None):
    cal = -59 if cal is None else cal
    return max(0.1, min(100.0, 10 ** ((cal - rssi) / 20)))


def kind_color(kind):
    if kind in ("iBeacon", "Eddystone"):
        return PURP
    if kind in ("Heart-rate monitor", "Fitness band", "Blood-pressure monitor", "Thermometer"):
        return PINK
    if kind.endswith("device"):
        return OPEN
    return DIM if kind == "Unknown gadget" else ACCENT


def eddystone(d):
    if not d:
        return ["Empty frame"]
    if d[0] == 0x10 and len(d) >= 3:
        url = {0: "http://www.", 1: "https://www.", 2: "http://", 3: "https://"}.get(d[2], "")
        url += "".join(EDDY_EXP.get(b, chr(b) if 32 <= b < 127 else "") for b in d[3:])
        return ["Frame: URL", f"Link: {url}", "A beacon that points your phone to a web page."]
    if d[0] == 0x00:
        return ["Frame: UID (an ID number for the beacon)"]
    if d[0] == 0x20:
        return ["Frame: TLM (battery and temperature telemetry)"]
    return [f"Frame type 0x{d[0]:02X}"]


def describe_ad(r):
    L = []
    for t, d in r["structs"]:
        if t == 0x01 and d:
            bits = [n for b, n in ((1, "limited discoverable"), (2, "discoverable by everyone"),
                                   (4, "classic Bluetooth not supported"), (8, "also speaks classic Bluetooth"))
                    if d[0] & b]
            L.append((f"Flags: 0x{d[0]:02X}", ["Tells scanners how to treat this device.",
                                               ", ".join(bits) or "no special flags"]))
        elif t in (0x08, 0x09):
            L.append(("Name: " + d.decode("utf-8", "replace"),
                      ["The name the device shouts out." + (" (shortened)" if t == 0x08 else "")]))
        elif t in (0x02, 0x03):
            us = [int.from_bytes(d[i:i + 2], "little") for i in range(0, len(d) - 1, 2)]
            L.append(("Services: " + ", ".join(f"0x{u:04X}" for u in us),
                      [f"0x{u:04X}: {UUIDS.get(u, 'a vendor or standard service')}" for u in us]))
        elif t == 0x0A and d:
            L.append((f"TX power: {d[0] - 256 if d[0] > 127 else d[0]} dBm", ["How loudly the device says it shouts."]))
        elif t == 0x16 and len(d) >= 2:
            u = int.from_bytes(d[:2], "little")
            L.append((f"Service data: 0x{u:04X} ({UUIDS.get(u, 'vendor service')})",
                      eddystone(d[2:]) if u == 0xFEAA else [f"Data: {d[2:].hex()}"]))
        elif t == 0xFF and len(d) >= 2:
            c, m = int.from_bytes(d[:2], "little"), d[2:]
            cname = COMPANIES.get(c) or f"company 0x{c:04X}"
            lines = [f"Data: {m.hex()}"]
            if r["beacon"] == "iBeacon":
                lines = [f"UUID: {m[2:18].hex()}",
                         f"Major {int.from_bytes(m[18:20], 'big')}, minor {int.from_bytes(m[20:22], 'big')}",
                         "An iBeacon: apps use the UUID, major and minor to know which beacon is nearby."]
            elif c == 0x004C:
                lines.append("Apple's Continuity messages (phones, watches, AirPods) use this.")
            L.append((f"Manufacturer: {cname}", lines))
        else:
            L.append((f"Type 0x{t:02X}: {d.hex()[:40]}", ["An advert field I don't decode yet."]))
    return L


# ---------------------------------------------------------------- Bluetooth LE: capture
def hci_cmd(opcode, params=b""):
    return struct.pack("<BHB", 0x01, opcode, len(params)) + params


class BleScanner(threading.Thread):
    """Listens for BLE adverts through a raw HCI socket (Linux, needs sudo and a Bluetooth adapter)."""

    def __init__(self, out, dev=0, active=False):
        super().__init__(daemon=True)
        self.out, self.halt, self.active = out, threading.Event(), active
        self.sock = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_RAW, socket.BTPROTO_HCI)
        try:
            self.sock.bind((dev,))
            flt = struct.pack("<IIIH2x", 1 << 4, 0xFFFFFFFF, 0xFFFFFFFF, 0)
            self.sock.setsockopt(getattr(socket, "SOL_HCI", 0), getattr(socket, "HCI_FILTER", 2), flt)
        except OSError:
            self.sock.close()
            raise
        self.sock.settimeout(0.5)

    def run(self):
        try:
            self.sock.send(hci_cmd(0x200B, struct.pack("<BHHBB", 1 if self.active else 0, 16, 16, 0, 0)))
            self.sock.send(hci_cmd(0x200C, b"\x01\x00"))
        except OSError as e:
            self.out.put(("error", str(e)))
            self.sock.close()
            return
        while not self.halt.is_set():
            try:
                pkt = self.sock.recv(300)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(pkt) < 4 or pkt[0] != 4:
                continue
            if pkt[1] == 0x0E and len(pkt) >= 7 and pkt[4:6] in (b"\x0b\x20", b"\x0c\x20") and pkt[6] != 0:
                self.out.put(("error", f"The adapter refused to scan (status 0x{pkt[6]:02x}). "
                                       "Is it turned on, or is another program scanning?"))
                break
            reports = parse_adv_report(pkt)
            if reports:
                self.out.put((time.time(), pkt, reports))
        try:
            self.sock.send(hci_cmd(0x200C, b"\x00\x00"))
        except OSError:
            pass
        self.sock.close()


def ad(t, payload):
    return bytes([len(payload) + 1, t]) + payload


def build_adv_event(addr, atype, evt, data, rssi):
    a = bytes(int(x, 16) for x in addr.split(":"))[::-1]
    params = bytes([0x02, 1, evt, atype]) + a + bytes([len(data)]) + data + bytes([rssi & 0xFF])
    return bytes([0x04, 0x3E, len(params)]) + params


def demo_devices():
    fl = ad(0x01, b"\x06")
    uuid = bytes.fromhex("FA570E7A5E1B4E3F9D0E2C8B1A6C0042")
    return [
        {"addr": "C4:7F:00:51:AA:01", "atype": 1, "evt": 0, "rssi": -46, "rate": 0.7,
         "data": fl + ad(0x09, b"Rusty's Tag") + ad(0x0A, b"\x04")},
        {"addr": "E2:11:90:3C:5D:7B", "atype": 1, "evt": 0, "rssi": -63, "rate": 0.5,
         "data": fl + ad(0x03, b"\x0d\x18") + ad(0x09, b"Pulse Band") + ad(0xFF, b"\x87\x00\x01\x02")},
        {"addr": "D9:42:6E:00:13:99", "atype": 1, "evt": 3, "rssi": -71, "rate": 0.4,
         "data": fl + ad(0xFF, b"\x4c\x00\x02\x15" + uuid + struct.pack(">HH", 1, 42) + b"\xc5")},
        {"addr": "F0:0D:AA:21:C3:08", "atype": 1, "evt": 3, "rssi": -78, "rate": 0.3,
         "data": ad(0x03, b"\xaa\xfe") + ad(0x16, b"\xaa\xfe\x10\xe4\x03foxes\x07")},
        {"addr": "5A:3E:81:C9:04:62", "atype": 1, "evt": 0, "rssi": -58, "rate": 0.6,
         "data": ad(0x01, b"\x1a") + ad(0xFF, b"\x4c\x00\x10\x05\x01\x18\x2e\x41\x9f")},
        {"addr": "00:1A:7D:DA:71:13", "atype": 0, "evt": 0, "rssi": -82, "rate": 0.3,
         "data": fl + ad(0x03, b"\x12\x18") + ad(0x09, b"Foxboard")},
        {"addr": "C8:2E:18:77:0B:AD", "atype": 1, "evt": 0, "rssi": -55, "rate": 0.5,
         "data": fl + ad(0x09, b"Lumi Bulb") + ad(0xFF, b"\xe5\x02\x07\x01")},
        {"addr": "F3:5C:20:AB:6E:11", "atype": 1, "evt": 3, "rssi": -88, "rate": 0.25,
         "data": ad(0x03, b"\x1a\x18") + ad(0x09, b"Weather Tag") + ad(0xFF, b"\x99\x04\x05\x12\x34")},
        {"addr": "2B:90:FE:12:77:C0", "atype": 1, "evt": 3, "rssi": -92, "rate": 0.2,
         "data": ad(0xFF, b"\xff\xff\xde\xad\xbe\xef")},
        {"addr": "6D:A2:55:19:E0:34", "atype": 1, "evt": 0, "rssi": -67, "rate": 0.4,
         "data": fl + ad(0xFF, b"\x06\x00\x01\x09\x20\x02")},
    ]


class BleDemo(threading.Thread):
    """Pretend gadgets for Practice mode. The adverts are built in the real HCI format."""

    def __init__(self, out):
        super().__init__(daemon=True)
        self.out, self.halt = out, threading.Event()
        now = time.time()
        self.devs = [dict(d, away=now + random.uniform(0, 8)) for d in demo_devices()]

    def run(self):
        while not self.halt.is_set():
            now = time.time()
            for d in self.devs:
                if d["away"] > now:
                    continue
                if random.random() < 0.002:  # wanders out of range for a while
                    d["away"] = now + random.uniform(6, 25)
                    continue
                if random.random() < d["rate"]:
                    d["rssi"] = max(-98, min(-35, d["rssi"] + random.gauss(0, 1.8)))
                    pkt = build_adv_event(d["addr"], d["atype"], d["evt"], d["data"], int(d["rssi"]))
                    self.out.put((now, pkt, parse_adv_report(pkt)))
            time.sleep(0.1)


def write_ble_pcap(path, items):
    """Wireshark opens this as Bluetooth HCI packets (link type 201)."""
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 201))
        for ts, raw in items:
            f.write(pcap_record(ts, b"\x00\x00\x00\x01" + raw))
    own(path)


def read_ble_pcap(path):
    with open(path, "rb") as f:
        data = f.read()
    kinds = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
             b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}
    if len(data) < 24 or data[:4] not in kinds:
        raise ValueError("That isn't a classic .pcap file (pcapng isn't supported here).")
    end, res = kinds[data[:4]]
    link = struct.unpack(end + "I", data[20:24])[0] & 0x0FFFFFFF
    if link not in (201, 187):
        raise ValueError("That capture isn't a Bluetooth HCI capture.")
    pos, out = 24, []
    while pos + 16 <= len(data) and len(out) < 20000:
        sec, frac, incl, _ = struct.unpack(end + "IIII", data[pos:pos + 16])
        raw = data[pos + 16:pos + 16 + incl]
        pos += 16 + incl
        if link == 201:
            raw = raw[4:]
        if raw[:1] == b"\x04":
            out.append((sec + frac * res, raw))
    if not out:
        raise ValueError("No Bluetooth events found in that file.")
    return out


def adapters():
    try:
        names = sorted(n for n in os.listdir("/sys/class/bluetooth") if n.startswith("hci"))
    except OSError:
        names = []
    return names or ["hci0"]


def adapter_id(name):
    try:
        return int(name[3:])
    except ValueError:
        return 0


# ---------------------------------------------------------------- Rusty's wardrobe
class Mascot6(ps.Mascot):
    def __init__(self, parent):
        self.cos, self.outfit = {}, {"hat": HATS[0], "face": FACES[0], "neck": NECKS[0]}
        super().__init__(parent)
        c, D, G = self.c, DARK, self.GOLD

        def put(name, item):
            c.move(item, 0, self.off)  # line up with the bobbing fox
            c.itemconfig(item, state="hidden")
            self.cos.setdefault(name, []).append(item)

        put("Top hat", c.create_rectangle(37, 6, 59, 26, fill="#2b2b3a", outline=D))
        put("Top hat", c.create_rectangle(31, 24, 65, 30, fill="#2b2b3a", outline=D))
        put("Top hat", c.create_rectangle(37, 20, 59, 24, fill=STOP, outline=""))
        put("Wizard hat", c.create_polygon(50, 0, 33, 28, 65, 28, fill="#6b4fbb", outline=D))
        put("Wizard hat", c.create_oval(27, 24, 71, 33, fill="#6b4fbb", outline=D))
        put("Wizard hat", c.create_text(47, 18, text="★", fill=YEL, font=("TkDefaultFont", 8)))
        put("Party hat", c.create_polygon(48, 8, 39, 30, 57, 30, fill=PINK, outline=D))
        put("Party hat", c.create_polygon(44, 20, 52, 20, 54, 26, 42, 26, fill=YEL, outline=""))
        put("Party hat", c.create_oval(44, 3, 52, 11, fill=YEL, outline=""))
        put("Shades", c.create_rectangle(26, 42, 43, 58, fill=D, outline="#44475a"))
        put("Shades", c.create_rectangle(53, 42, 70, 58, fill=D, outline="#44475a"))
        put("Shades", c.create_line(43, 49, 53, 49, width=3, fill=D))
        put("Shades", c.create_line(29, 46, 33, 46, fill="white"))
        put("Shades", c.create_line(56, 46, 60, 46, fill="white"))
        put("Eyepatch", c.create_oval(27, 41, 41, 58, fill=D, outline=""))
        put("Eyepatch", c.create_line(27, 46, 16, 38, width=2, fill=D))
        put("Eyepatch", c.create_line(41, 45, 74, 34, width=2, fill=D))
        put("Monocle", c.create_oval(52, 40, 72, 60, outline=G, width=2))
        put("Monocle", c.create_line(70, 58, 78, 78, fill=G))
        put("Bow tie", c.create_polygon(48, 82, 36, 76, 36, 90, fill=PINK, outline=D))
        put("Bow tie", c.create_polygon(48, 82, 60, 76, 60, 90, fill=PINK, outline=D))
        put("Bow tie", c.create_oval(44, 79, 52, 87, fill="#c2468f", outline=D))
        self.refresh_costume()

    def set_level(self, lv):
        super().set_level(lv)
        self.refresh_costume()

    def refresh_costume(self):
        if not self.cos:
            return
        c, want = self.c, set(self.outfit.values())
        for name, items in self.cos.items():
            for it in items:
                c.itemconfig(it, state="normal" if name in want else "hidden")
        if not self.outfit["hat"].startswith("Auto"):
            c.itemconfig(self.crown, state="hidden")
        if not self.outfit["neck"].startswith("Auto"):
            c.itemconfig(self.scarf, state="hidden")

    def wear(self, slot, name, speak=True):
        self.outfit[slot] = name
        self.set_level(self.level)
        if speak:
            self.say(line("wear"), "happy", 4)


# ---------------------------------------------------------------- replay and favorites for Watch traffic
def way_of(p):
    a, b = where(p["src"]), where(p["dst"])
    if a == "home network" and b == "internet":
        return "sent"
    if a == "internet" and b == "home network":
        return "got"
    return "local"


class TrafficTab6(ps.TrafficTab):
    SPEEDS = {"0.5x": 0.5, "1x": 1, "2x": 2, "5x": 5, "Max": 50}

    def __init__(self, parent, mascot, prog, cap):
        self.rp = None
        super().__init__(parent, mascot, prog, cap)
        bar = tk.Frame(self, bg=BG)
        bar.pack(fill="x", pady=(0, 4), before=self.fun_frame)
        button(bar, "★ Save filter", self.save_favorite, PANEL, YEL, tip="Keep the current filter as a favorite").pack(side="left")
        self.fav_mb = tk.Menubutton(bar, text="Favorites ▾", bg=PANEL, fg=FG, activebackground="#34374b",
                                    activeforeground=FG, relief="flat", padx=12, pady=4, cursor="hand2",
                                    font=("TkDefaultFont", 10, "bold"))
        self.fav_menu = tk.Menu(self.fav_mb, tearoff=0, bg=PANEL, fg=FG, activebackground=ACCENT,
                                activeforeground=DARK)
        self.fav_mb["menu"] = self.fav_menu
        self.fav_mb.pack(side="left", padx=6)
        self.rebuild_favs()
        tk.Frame(bar, bg="#34374b", width=2, height=22).pack(side="left", padx=12)
        self.rp_btn = button(bar, "▶ Replay", self.toggle_replay, tip="Watch the capture play back as moving packets")
        self.rp_btn.pack(side="left")
        button(bar, "■", self.stop_replay, PANEL, FG, tip="Stop replay").pack(side="left", padx=4)
        self.speed = tk.StringVar(value="1x")
        ttk.Combobox(bar, textvariable=self.speed, values=list(self.SPEEDS), width=5, state="readonly").pack(side="left")
        self.rp_bar = ttk.Progressbar(bar, mode="determinate", length=160, maximum=100,
                                      style="Scan.Horizontal.TProgressbar")
        self.rp_bar.pack(side="left", padx=8)
        self.rp_lbl = tk.Label(bar, text="", bg=BG, fg=DIM)
        self.rp_lbl.pack(side="left")

    # ---- favorites
    def rebuild_favs(self):
        m = self.fav_menu
        m.delete(0, "end")
        for f in EXTRAS.data["favs"]:
            m.add_command(label=f"{f['name']}    {f['filter']}", command=lambda s=f["filter"]: self.use_fav(s))
        m.add_separator()
        m.add_command(label="Manage favorites...", command=self.manage_favs)

    def use_fav(self, flt):
        self.fvar.set(flt)
        self.apply_filter()

    def save_favorite(self):
        text, favs = self.fvar.get().strip(), EXTRAS.data["favs"]
        if not text:
            self.mascot.say("Type a filter first, then I'll keep it safe!", "idle", 5)
            return
        try:
            compile_filter(text)
        except ValueError:
            self.mascot.say(line("badfilter"), "idle", 6)
            return
        if any(f["filter"] == text for f in favs):
            self.mascot.say("That one's already a favorite!", "idle", 5)
            return
        name = simpledialog.askstring("Name your favorite", "Give this filter a name:", initialvalue=text, parent=self)
        if not name:
            return
        favs.append({"name": name.strip()[:30], "filter": text})
        EXTRAS.save()
        self.rebuild_favs()
        self.mascot.say(line("fav"), "happy", 6)
        self.prog.add("fav_saved")
        self.prog.gain(5)

    def manage_favs(self):
        win = tk.Toplevel(self)
        win.title("Favorite filters")
        win.configure(bg=BG)
        win.geometry("460x320")
        lb = tk.Listbox(win, bg=PANEL, fg=FG, selectbackground="#44475a", bd=0, highlightthickness=0,
                        font=("TkDefaultFont", 11))
        lb.pack(fill="both", expand=True, padx=14, pady=(14, 6))

        def fill():
            lb.delete(0, "end")
            for f in EXTRAS.data["favs"]:
                lb.insert("end", f"{f['name']}   ({f['filter']})")

        def delete():
            sel = lb.curselection()
            if sel:
                del EXTRAS.data["favs"][sel[0]]
                EXTRAS.save()
                fill()
                self.rebuild_favs()

        fill()
        row = tk.Frame(win, bg=BG)
        row.pack(fill="x", padx=14, pady=(0, 14))
        button(row, "Delete selected", delete, STOP).pack(side="left")
        button(row, "Close", win.destroy, PANEL, FG).pack(side="right")

    # ---- replay
    def on_select(self, _=None):
        if self.rp and not self.rp["paused"]:
            return  # the replay is moving the selection itself
        super().on_select(_)

    def toggle(self):
        self.stop_replay()
        super().toggle()

    def open_file(self):
        self.stop_replay()
        super().open_file()

    def toggle_replay(self):
        if self.rp is None:
            self.start_replay()
            return
        self.rp["paused"] = not self.rp["paused"]
        recolor(self.rp_btn, "Resume" if self.rp["paused"] else "Pause")

    def start_replay(self):
        if self.sniffer:
            self.mascot.say("Stop watching first, then I can replay!", "idle", 6)
            return
        items = [it for it in self.cap.pkts if self.fn is None or self.fn(it[2])]
        if len(items) < 2:
            self.mascot.say("Capture or open some packets first, then I can replay them!", "idle", 6)
            return
        times, t, prev = [], 0.0, items[0][0]
        for it in items:  # squash long quiet gaps so the replay stays lively
            t += min(it[0] - prev, 1.0)
            prev = it[0]
            times.append(t)
        self.rp = {"items": items, "times": times, "i": 0, "sim": 0.0, "wall": time.time(), "paused": False}
        self.hw.watching = True
        recolor(self.rp_btn, "Pause")
        self.mascot.base("scan")
        self.mascot.say(line("replay"), "scan", 6)
        self.step_replay()

    def step_replay(self):
        rp = self.rp
        if not rp:
            return
        now, items, n = time.time(), rp["items"], len(rp["items"])
        if not rp["paused"]:
            rp["sim"] += (now - rp["wall"]) * self.SPEEDS.get(self.speed.get(), 1)
        rp["wall"] = now
        sent, last = 0, None
        while rp["i"] < n and rp["times"][rp["i"]] <= rp["sim"]:
            p = items[rp["i"]][2]
            if sent < 8:
                self.hw.send(p["kind"], way_of(p))
                sent += 1
            last = p
            rp["i"] += 1
        if last and self.tree.exists(str(last["no"])):
            self.tree.selection_set(str(last["no"]))
            self.tree.see(str(last["no"]))
        self.rp_bar["value"] = 100 * rp["i"] / n
        self.rp_lbl.configure(text=f"{rp['i']:,}/{n:,}")
        if rp["i"] >= n:
            self.stop_replay(done=True)
            return
        self.after(33, self.step_replay)

    def stop_replay(self, done=False):
        if not self.rp:
            return
        self.rp = None
        recolor(self.rp_btn, "▶ Replay")
        self.hw.watching = bool(self.sniffer)
        self.rp_bar["value"] = 0
        self.rp_lbl.configure(text="")
        self.mascot.base("idle")
        if done:
            self.mascot.say(line("replay_done"), "happy", 7)
            self.prog.add("replays")
            self.prog.gain(10)


# ---------------------------------------------------------------- the Bluetooth tab
class BleTab(tk.Frame):
    COLS = [("name", "Name", 150), ("addr", "Address", 140), ("kind", "Looks like", 150), ("co", "Company", 110),
            ("rssi", "dBm", 50), ("dist", "Distance", 75), ("seen", "Seen", 50), ("ago", "Last", 65)]

    def __init__(self, parent, mascot, prog):
        super().__init__(parent, bg=BG)
        self.mascot, self.prog = mascot, prog
        self.q, self.worker = queue.Queue(), None
        self.devs, self.raws, self.sel = {}, deque(maxlen=20000), None
        self.xp_budget, self.quiet, self.sweep = 30, 0.0, 0.0
        self.practice, self.active = tk.BooleanVar(value=False), tk.BooleanVar(value=False)
        self.search, self.minrssi = tk.StringVar(), tk.IntVar(value=-100)

        top = tk.Frame(self, bg=BG)
        top.pack(fill="x", pady=(10, 4))
        self.btn = button(top, "Start scanning", self.toggle, tip="Listen for Bluetooth LE adverts (needs sudo)")
        self.btn.pack(side="left")
        button(top, "Open...", self.open_file, PANEL, FG, tip="Open a Bluetooth .pcap").pack(side="left", padx=(14, 0))
        button(top, "Save .pcap", self.save_pcap, PANEL, FG, tip="Wireshark can open this").pack(side="left", padx=6)
        button(top, "Export CSV/JSON", self.export, PANEL, FG).pack(side="left")
        button(top, "Clear", self.clear, PANEL, FG).pack(side="left", padx=6)
        check(top, "Practice mode (pretend devices)", self.practice).pack(side="right")
        check(top, "Active scan", self.active).pack(side="right", padx=8)
        names = adapters()
        self.adapter = tk.StringVar(value=names[0])
        ttk.Combobox(top, textvariable=self.adapter, values=names, width=8, state="readonly").pack(side="right")
        tk.Label(top, text="Adapter", bg=BG, fg=DIM).pack(side="right", padx=6)

        fr = tk.Frame(self, bg=BG)
        fr.pack(fill="x", pady=(0, 4))
        tk.Label(fr, text="Search", bg=BG, fg=DIM).pack(side="left")
        ttk.Entry(fr, textvariable=self.search, width=26).pack(side="left", padx=8, ipady=3)
        tk.Label(fr, text="Hide signals weaker than", bg=BG, fg=DIM).pack(side="left", padx=(16, 6))
        tk.Scale(fr, from_=-100, to=-30, orient="horizontal", variable=self.minrssi, length=180, showvalue=False,
                 bg=BG, fg=FG, troughcolor=PANEL, highlightthickness=0, bd=0).pack(side="left")
        self.rssi_lbl = tk.Label(fr, bg=BG, fg=DIM, width=9)
        self.rssi_lbl.pack(side="left")
        self.msg = tk.StringVar(value="Not scanning yet. Press Start scanning, or turn on Practice mode.")
        tk.Label(self, textvariable=self.msg, bg=BG, fg=DIM, anchor="w").pack(fill="x")

        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, pady=(4, 0))
        side = tk.Frame(body, bg=BG)
        side.pack(side="right", padx=(12, 0), anchor="n")
        self.radar = tk.Canvas(side, width=300, height=300, bg=PANEL, highlightthickness=0)
        self.radar.pack()
        self.radar.bind("<Button-1>", self.radar_click)
        self.graph = tk.Canvas(side, width=300, height=100, bg=PANEL, highlightthickness=0)
        self.graph.pack(pady=(6, 0))
        left = tk.Frame(body, bg=BG)
        left.pack(side="left", fill="both", expand=True)
        self.tree = make_tree(left, self.COLS)
        for tag, col in (("beacon", PURP), ("body", PINK), ("named", OPEN), ("other", DIM)):
            self.tree.tag_configure(tag, foreground=col)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)
        df = tk.Frame(left, bg=BG)
        df.pack(fill="x", pady=(6, 0))
        self.hex = tk.Text(df, width=44, height=8, bg=PANEL, fg=OPEN, bd=0, highlightthickness=0,
                           font=("TkFixedFont", 9), state="disabled", wrap="none")
        self.hex.pack(side="right", fill="y")
        self.dtree = ttk.Treeview(df, show="tree", height=8, selectmode="browse")
        self.dtree.pack(side="left", fill="both", expand=True)
        self.dtree.insert("", "end", text="Click a device above to take its advert apart!")
        self.poll()
        self.refresh()
        self.tick()

    # ---- starting and stopping
    def explain_fail(self, why):
        if messagebox.askyesno("Bluetooth not available", BLE_HELP + why + "\n\nTry Practice mode (pretend devices) instead?"):
            self.practice.set(True)
            self.toggle()

    def toggle(self):
        if self.worker:
            self.stop()
            return
        try:
            if self.practice.get():
                w = BleDemo(self.q)
            else:
                w = BleScanner(self.q, adapter_id(self.adapter.get()), self.active.get())
        except PermissionError:
            self.explain_fail("Permission denied. Start PortScope with sudo.")
            return
        except (AttributeError, OSError) as e:
            self.explain_fail(str(e))
            return
        w.start()
        self.worker = w
        recolor(self.btn, "Stop scanning", STOP)
        self.msg.set("Scanning... devices appear as they shout. Click one to take its advert apart.")
        self.mascot.base("scan")
        self.mascot.say(line("ble_demo" if self.practice.get() else "ble_on"), "scan", 8)

    def stop(self):
        if self.worker:
            self.worker.halt.set()
            self.worker = None
        recolor(self.btn, "Start scanning", ACCENT)
        self.mascot.base("idle")
        self.msg.set(f"Stopped. {len(self.devs)} device(s) seen, {len(self.raws):,} adverts recorded.")

    def clear(self):
        self.devs.clear()
        self.raws.clear()
        self.sel = None
        self.tree.delete(*self.tree.get_children())
        self.dtree.delete(*self.dtree.get_children())
        self.dtree.insert("", "end", text="Click a device above to take its advert apart!")
        self.hex.configure(state="normal")
        self.hex.delete("1.0", "end")
        self.hex.configure(state="disabled")
        self.msg.set("Cleared.")

    # ---- incoming adverts
    def poll(self):
        n, adverts = 0, 0
        try:
            while n < 300:
                item = self.q.get_nowait()
                n += 1
                if item[0] == "error":
                    self.stop()
                    self.explain_fail(item[1])
                    continue
                ts, raw, reports = item
                self.raws.append((ts, raw))
                for r in reports:
                    self.see(ts, raw, r)
                adverts += len(reports)
        except queue.Empty:
            pass
        if adverts:
            self.prog.add("ble_adverts", adverts)
        self.after(100, self.poll)

    def see(self, ts, raw, r):
        a = r["addr"]
        d = self.devs.get(a)
        if d is None:
            d = {"addr": a, "atype": r["atype"], "angle": (int(a.replace(":", ""), 16) % 3600) / 3600 * 2 * math.pi,
                 "name": "", "kind": "", "company": "", "hist": deque(maxlen=60), "count": 0, "first": ts,
                 "txcal": None, "xy": (0, 0), "last": ts, "rssi": r["rssi"], "adv": r, "raw": raw}
            self.devs[a] = d
            self.new_device(d, r)
        d["count"] += 1
        d["last"], d["rssi"], d["adv"], d["raw"] = ts, r["rssi"], r, raw
        d["hist"].append(r["rssi"])
        if r["name"]:
            d["name"] = r["name"]
        if r["kind"] not in ("Unknown gadget", "Named gadget") or not d["kind"]:
            d["kind"] = r["kind"]
        if r["company"] is not None:
            d["company"] = COMPANIES.get(r["company"]) or f"0x{r['company']:04X}"
        if r["beacon"] == "iBeacon" and len(r["mfr"]) >= 23:
            v = r["mfr"][22]
            d["txcal"] = v - 256 if v > 127 else v

    def new_device(self, d, r):
        self.prog.add("ble_devices")
        if self.xp_budget > 0:
            self.xp_budget -= 2
            self.prog.gain(2)
        if r["beacon"]:
            self.prog.add("beacons")
        if 0x180D in r["uuids"]:
            self.prog.add("hr_devices")
        now = time.time()
        if now > self.quiet:
            self.quiet = now + 8
            self.mascot.say(line("ble_first") if len(self.devs) == 1 else
                            f"Another one! {r['kind']} spotted. Click it to take its advert apart.", "happy", 6)

    # ---- the table
    def refresh(self):
        now = time.time()
        q, lo = self.search.get().strip().lower(), self.minrssi.get()
        self.rssi_lbl.configure(text=f"{lo} dBm")
        vis = []
        for a, d in self.devs.items():
            ok = d["rssi"] >= lo and (not q or q in f"{d['name']} {a} {d['kind']} {d['company']}".lower())
            exists = self.tree.exists(a)
            if ok and not exists:
                self.tree.insert("", "end", iid=a, values=("",) * 8)
            elif not ok and exists:
                self.tree.delete(a)
            if ok:
                vis.append(d)
                kind = d["kind"]
                tag = ("beacon" if kind in ("iBeacon", "Eddystone") else "body" if kind_color(kind) == PINK
                       else "named" if d["name"] else "other")
                self.tree.item(a, tags=(tag,), values=(
                    d["name"] or "(no name)", a, kind, d["company"] or "-", d["rssi"],
                    f"~{est_dist(d['rssi'], d['txcal']):.1f} m", d["count"], f"{int(now - d['last'])}s ago"))
        vis.sort(key=lambda d: -d["rssi"])
        for i, d in enumerate(vis):
            self.tree.move(d["addr"], "", i)
        self.after(500, self.refresh)

    def on_select(self, _=None):
        sel = self.tree.selection()
        d = self.devs.get(sel[0]) if sel else None
        if not d:
            return
        self.sel = d["addr"]
        r = d["adv"]
        self.dtree.delete(*self.dtree.get_children())
        dist = est_dist(d["rssi"], d["txcal"])
        head = [(f"Address: {d['addr']}", [f"Type: {d['atype']}", ADDR_NOTES.get(d["atype"], "")]),
                ("Signal", [f"Strength: {d['rssi']} dBm (closer to zero is stronger)",
                            f"Rough distance: about {dist:.1f} m. Walls and bodies make this guess very wobbly!"]),
                (f"Advert type: {r['evt']}", [EVT_NOTES.get(r["evt"], "")])] + describe_ad(r)
        for title, lines in head:
            parent = self.dtree.insert("", "end", text=title, open=True)
            for ln in lines:
                if ln:
                    self.dtree.insert(parent, "end", text=ln)
        self.hex.configure(state="normal")
        self.hex.delete("1.0", "end")
        self.hex.insert("end", hexdump(d["raw"]))
        self.hex.configure(state="disabled")
        self.mascot.say(BLE_EXPLAIN.get(d["kind"], "A Bluetooth LE gadget shouting 'I'm here!' so nearby devices can find it."),
                        "happy", 10)

    def radar_click(self, e):
        best, bd = None, 18 ** 2
        for d in self.devs.values():
            dd = (d["xy"][0] - e.x) ** 2 + (d["xy"][1] - e.y) ** 2
            if dd < bd:
                best, bd = d, dd
        if best and self.tree.exists(best["addr"]):
            self.tree.selection_set(best["addr"])
            self.tree.see(best["addr"])

    # ---- radar and signal graph
    @staticmethod
    def rad(dist):
        return min(140, 28 * math.log2(1 + dist))

    def tick(self):
        c, now, small = self.radar, time.time(), ("TkDefaultFont", 8)
        c.delete("all")
        cx = cy = 150
        for dist in (1, 3, 10, 30):
            r = self.rad(dist)
            c.create_oval(cx - r, cy - r, cx + r, cy + r, outline="#34374b")
            c.create_text(cx + 3, cy - r + 7, text=f"{dist} m", fill=DIM, font=small, anchor="w")
        if self.worker:
            self.sweep = (self.sweep + 0.1) % 6.283
            for i in range(14):
                a = self.sweep - i * 0.07
                c.create_line(cx, cy, cx + 145 * math.cos(a), cy + 145 * math.sin(a),
                              fill=mix(ACCENT, PANEL, i / 14), width=2)
        for d in self.devs.values():
            age = now - d["last"]
            if age > 120:
                continue
            r = self.rad(est_dist(d["rssi"], d["txcal"]))
            x, y = cx + r * math.cos(d["angle"]), cy + r * math.sin(d["angle"])
            d["xy"] = (x, y)
            col = kind_color(d["kind"])
            if age > 20:
                col = mix(col, PANEL, min(0.85, (age - 20) / 100))
            if age < 0.8:
                rr = 4 + age * 16
                c.create_oval(x - rr, y - rr, x + rr, y + rr, outline=mix(col, PANEL, age / 0.8))
            c.create_oval(x - 4, y - 4, x + 4, y + 4, fill=col, outline="white" if d["addr"] == self.sel else "")
            if d["addr"] == self.sel or (d["name"] and age < 6):
                c.create_text(x + 7, y - 7, text=d["name"] or d["addr"][-5:], anchor="w", fill=FG, font=small)
        c.create_oval(cx - 5, cy - 5, cx + 5, cy + 5, fill=ACCENT, outline="")
        g = self.graph
        g.delete("all")
        g.create_text(8, 9, anchor="w", fill=DIM, font=small, text="Signal strength (stronger = higher)")
        d = self.devs.get(self.sel)
        if d and len(d["hist"]) > 1:
            pts = []
            for i, v in enumerate(d["hist"]):
                pts += [8 + i * 284 / 59, 92 - (max(-100, min(-30, v)) + 100)]
            g.create_line(*pts, fill=ACCENT, width=2)
            g.create_text(292, 9, anchor="e", fill=FG, font=small, text=f"{d['rssi']} dBm")
        self.after(60, self.tick)

    # ---- files
    def save_pcap(self):
        if not self.raws:
            messagebox.showinfo("Nothing to save", "Scan for some Bluetooth devices first.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".pcap", initialfile="bluetooth.pcap",
                                            filetypes=[("Capture file (.pcap)", "*.pcap")])
        if not path:
            return
        try:
            write_ble_pcap(path, list(self.raws))
        except OSError as e:
            messagebox.showerror("Couldn't save", str(e))
            return
        self.msg.set(f"Saved {len(self.raws):,} adverts to {path}. Wireshark can open it!")
        self.mascot.say("Saved! Open it in Wireshark and look for 'LE Advertising Report' events.", "happy", 8)
        self.prog.add("ble_saves")
        self.prog.gain(20)

    def export(self):
        if not self.devs:
            messagebox.showinfo("Nothing to export", "Scan for some Bluetooth devices first.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv", initialfile="bluetooth_devices.csv",
                                            filetypes=[("Spreadsheet (.csv)", "*.csv"), ("JSON (.json)", "*.json")])
        if not path:
            return
        rows = [{"address": d["addr"], "address_type": d["atype"], "name": d["name"], "looks_like": d["kind"],
                 "company": d["company"], "last_dbm": d["rssi"],
                 "average_dbm": round(sum(d["hist"]) / len(d["hist"]), 1),
                 "rough_distance_m": round(est_dist(d["rssi"], d["txcal"]), 1), "adverts": d["count"]}
                for d in self.devs.values()]
        try:
            with open(path, "w", newline="", encoding="utf-8") as f:
                if path.lower().endswith(".json"):
                    json.dump(rows, f, indent=2)
                else:
                    w = csv.DictWriter(f, fieldnames=list(rows[0]))
                    w.writeheader()
                    w.writerows(rows)
        except OSError as e:
            messagebox.showerror("Couldn't save", str(e))
            return
        own(path)
        self.msg.set(f"Exported {len(rows)} device(s) to {path}")
        self.prog.add("exports")
        self.prog.gain(20)

    def open_file(self):
        path = filedialog.askopenfilename(title="Open a Bluetooth capture", filetypes=OPEN_TYPES)
        if not path:
            return
        try:
            items = read_ble_pcap(path)
        except (OSError, ValueError, struct.error) as e:
            messagebox.showerror("Can't open that file", str(e))
            return
        if self.worker:
            self.stop()
        self.clear()
        for ts, pkt in items:
            self.raws.append((ts, pkt))
            for r in parse_adv_report(pkt):
                self.see(ts, pkt, r)
        now = time.time()
        for d in self.devs.values():
            d["last"] = now
        self.msg.set(f"Opened {os.path.basename(path)}: {len(self.raws):,} adverts from {len(self.devs)} device(s).")
        self.mascot.say(line("opened"), "happy", 8)
        self.prog.add("pcap_opens")
        self.prog.gain(25)


# ---------------------------------------------------------------- guided missions
MISSIONS = [
    {"id": "m1", "name": "First Sniff", "patch": "Sniffer Patch", "xp": 100,
     "story": "Every great fox starts with a sniff. Let's knock on a few doors and see what answers!",
     "steps": [("Run a port scan", "scans", 1, "Open Scan ports and press Scan.", "Scan ports"),
               ("Scan the practice server", "practice", 1, "Press the Practice server button.", "Scan ports"),
               ("Finish one Fox Quiz", "quizzes", 1, "Answer five questions in the Fox quiz tab.", "Fox quiz")]},
    {"id": "m2", "name": "Know Your Neighborhood", "patch": "Map Patch", "xp": 150,
     "story": "Time to meet the neighbors! Let's find the gadgets on your network and poke one politely.",
     "steps": [("Find devices on your network", "devices", 1,
                "Type your home range (like 192.168.1.0/24) and press Find devices.", "Find devices"),
               ("Scan a device from the map", "map_scans", 1, "Double-click a device on the map.", "Find devices"),
               ("Find an open port", "opens", 1, "Scan a device or this computer until a door opens.", "Scan ports")]},
    {"id": "m3", "name": "Packet Detective", "patch": "Detective Patch", "xp": 150,
     "story": "Packets leave clues everywhere. Let's collect some and take them apart, layer by layer.",
     "steps": [("Watch 200 packets", "packets", 200, "Start watching (run with sudo) and browse a website.", "Watch traffic"),
               ("Take apart 5 packets", "inspects", 5, "Click packets to see their layers.", "Watch traffic"),
               ("Spot a DNS lookup", "dns", 1, "Open a new website while watching.", "Watch traffic")]},
    {"id": "m4", "name": "Filter Wizard Training", "patch": "Wizard Patch", "xp": 200,
     "story": "Wizards don't search through every packet. They cast filters. Ready for some spells?",
     "steps": [("Use 3 filters", "filters", 3, "Try dns, then tcp, then not arp.", "Watch traffic"),
               ("Save a favorite filter", "fav_saved", 1, "Press the ★ Save filter button.", "Watch traffic"),
               ("Follow a conversation", "follows", 1, "Select a TCP packet and press Follow conversation.", "Watch traffic")]},
    {"id": "m5", "name": "Time Capsule", "patch": "Capsule Patch", "xp": 250,
     "story": "Captures are time machines. Let's save one, open one, and watch history replay.",
     "steps": [("Save a capture file", "pcap_saves", 1, "Press Save / convert in Watch traffic.", "Watch traffic"),
               ("Open a capture file", "pcap_opens", 1, "Press Open and pick a .pcap.", "Watch traffic"),
               ("Replay a capture", "replays", 1, "Press ▶ Replay and watch it play.", "Watch traffic")]},
    {"id": "m6", "name": "Bluetooth Safari", "patch": "Safari Patch", "xp": 250,
     "story": "The air is full of tiny whispers. Let's go on a safari and spot some Bluetooth gadgets!",
     "steps": [("Collect 25 Bluetooth adverts", "ble_adverts", 25, "Start scanning (Practice mode works!).", "Bluetooth"),
               ("Spot 5 Bluetooth devices", "ble_devices", 5, "Wait for more gadgets to show up.", "Bluetooth"),
               ("Save a Bluetooth capture", "ble_saves", 1, "Press Save .pcap.", "Bluetooth")]},
    {"id": "m7", "name": "Fox Scholar", "patch": "Scholar Patch", "xp": 300,
     "story": "Knowledge is the best tool in the kit. Let's see what you've learned!",
     "steps": [("Finish 3 quizzes", "quizzes", 3, "Play the Fox quiz three times.", "Fox quiz"),
               ("Get 5 out of 5", "perfect", 1, "Take your time and ace one!", "Fox quiz"),
               ("View capture stats twice", "stats_views", 2, "Open Stats with some packets loaded.", "Stats")]},
    {"id": "m8", "name": "Master of the Wire", "patch": "Master Patch", "xp": 500,
     "story": "The final mission. Show the wire who's boss!",
     "steps": [("Reach level 8", "level", 8, "Keep earning XP from everything you do.", "Rewards", True),
               ("Earn 12 trophies", "trophies", 12, "Check the Rewards tab for ideas.", "Rewards", True),
               ("Finish 4 daily challenges", "dailies", 4, "Daily challenges live in Rewards.", "Rewards")]},
]
MISSION_BY_ID = {m["id"]: m for m in MISSIONS}


class MissionsTab(tk.Frame):
    def __init__(self, parent, mascot, prog, go_tab):
        super().__init__(parent, bg=BG)
        self.mascot, self.prog, self.go_tab = mascot, prog, go_tab
        self.st = EXTRAS.data["missions"]
        if self.st.get("active") and not self.st.get("base"):
            self.st["base"] = dict(prog.stats)
        self.view = self.st.get("active") or MISSIONS[-1]["id"]
        head = tk.Frame(self, bg=BG)
        head.pack(fill="x", pady=(14, 6))
        tk.Label(head, text="Missions with Rusty", bg=BG, fg=ACCENT, font=("TkDefaultFont", 12, "bold")).pack(side="left")
        self.count = tk.Label(head, bg=BG, fg=YEL)
        self.count.pack(side="right")
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True)
        left = tk.Frame(body, bg=BG)
        left.pack(side="left", fill="y")
        self.tree = make_tree(left, [("m", "Mission", 210), ("s", "Status", 80), ("r", "Reward", 80)],
                              fill="y", expand=False)
        for tag, col in (("done", YEL), ("active", ACCENT), ("locked", DIM)):
            self.tree.tag_configure(tag, foreground=col)
        for m in MISSIONS:
            self.tree.insert("", "end", iid=m["id"], values=("", "", ""))
        self.tree.bind("<<TreeviewSelect>>", self.on_pick)
        right = tk.Frame(body, bg=PANEL, padx=20, pady=16)
        right.pack(side="left", fill="both", expand=True, padx=(12, 0))
        self.title = tk.Label(right, bg=PANEL, fg=FG, anchor="w", font=("TkDefaultFont", 15, "bold"))
        self.title.pack(fill="x")
        self.story = tk.Label(right, bg=PANEL, fg=DIM, anchor="w", justify="left", wraplength=520)
        self.story.pack(fill="x", pady=(2, 10))
        self.rows = []
        for _ in range(3):
            f = tk.Frame(right, bg=PANEL)
            f.pack(fill="x", pady=8)
            lbl = tk.Label(f, bg=PANEL, fg=FG, anchor="w", font=("TkDefaultFont", 11, "bold"))
            lbl.pack(anchor="w")
            row2 = tk.Frame(f, bg=PANEL)
            row2.pack(fill="x", pady=(2, 0))
            bar = tk.Canvas(row2, width=220, height=10, bg=BG, highlightthickness=0)
            bar.pack(side="left")
            cnt = tk.Label(row2, bg=PANEL, fg=DIM, width=12, anchor="w")
            cnt.pack(side="left", padx=8)
            btn = button(row2, "Take me there", None, BG, OPEN)
            btn.pack(side="left")
            hint = tk.Label(f, bg=PANEL, fg=DIM, anchor="w", wraplength=520, justify="left")
            hint.pack(anchor="w")
            self.rows.append((lbl, bar, cnt, btn, hint))
        self.reward = tk.Label(right, bg=PANEL, fg=YEL, anchor="w", font=("TkDefaultFont", 10, "bold"))
        self.reward.pack(fill="x", pady=(12, 0))
        self.refresh()
        self.loop()

    def value(self, s):
        stat, target = s[1], s[2]
        v = len(self.prog.have) if stat == "trophies" else self.prog.stats[stat]
        if not (len(s) > 5 and s[5]):
            v -= (self.st.get("base") or {}).get(stat, 0)
        return max(0, min(v, target))

    def progress(self, s, m):
        if m["id"] in self.st["done"]:
            return s[2], s[2]
        if m["id"] != self.st["active"]:
            return 0, s[2]
        return self.value(s), s[2]

    def loop(self):
        m = MISSION_BY_ID.get(self.st["active"])
        if m and all(self.value(s) >= s[2] for s in m["steps"]):
            self.complete(m)
        if self.winfo_ismapped():
            self.refresh()
        self.after(1000, self.loop)

    def complete(self, m):
        self.st["done"].append(m["id"])
        self.prog.add("missions_done")
        lv = self.prog.gain(m["xp"], quiet=True)
        nxt = next((x for x in MISSIONS if x["id"] not in self.st["done"]), None)
        self.st["active"] = nxt["id"] if nxt else None
        self.st["base"] = dict(self.prog.stats) if nxt else None
        EXTRAS.save()
        msg = f"Mission complete: {m['name']}! You earned the {m['patch']} and {m['xp']} XP."
        msg += f" Next up: {nxt['name']}." if nxt else " That's ALL the missions. You're a Master of the Wire!"
        if lv:
            msg += f" LEVEL UP: {lv}!"
        self.mascot.say(msg, "happy", 10, prio=True)
        self.prog.party(80)
        self.view = nxt["id"] if nxt else m["id"]

    def announce(self):
        m = MISSION_BY_ID.get(self.st["active"])
        if m:
            self.mascot.say(f"{m['name']}: {m['story']} First step: {m['steps'][0][3]}", "happy", 12)

    def on_pick(self, _=None):
        sel = self.tree.selection()
        if not sel:
            return
        if sel[0] not in self.st["done"] and sel[0] != self.st["active"]:
            self.mascot.say("Finish the earlier missions first. No skipping ahead, clever fox!", "idle", 6)
            return
        self.view = sel[0]
        self.refresh()

    def refresh(self):
        for m in MISSIONS:
            state = ("done" if m["id"] in self.st["done"] else "active" if m["id"] == self.st["active"] else "locked")
            self.tree.item(m["id"], tags=(state,), values=(
                m["name"], {"done": "★ done", "active": "▶ active", "locked": "locked"}[state], f"+{m['xp']} XP"))
        self.count.configure(text=f"Patches: {len(self.st['done'])}/{len(MISSIONS)}")
        m = MISSION_BY_ID[self.view]
        self.title.configure(text=m["name"])
        self.story.configure(text=f"Rusty: {m['story']}")
        for (lbl, bar, cnt, btn, hint), s in zip(self.rows, m["steps"]):
            cur, target = self.progress(s, m)
            done = cur >= target
            lbl.configure(text=("★ " if done else "☆ ") + s[0], fg=ACCENT if done else FG)
            bar.delete("all")
            bar.create_rectangle(0, 0, 220 * cur / target, 10, fill=ACCENT if done else OPEN, outline="")
            cnt.configure(text=f"{cur:,}/{target:,}")
            btn.configure(command=lambda t=s[4]: self.go_tab(t))
            hint.configure(text="Hint: " + s[3])
        self.reward.configure(text=(f"Earned: {m['patch']} (+{m['xp']} XP)" if m["id"] in self.st["done"]
                                    else f"Reward: {m['patch']} and +{m['xp']} XP"))


# ---------------------------------------------------------------- put it all together
def go_tab(nb, name):
    for i in range(nb.index("end")):
        if nb.tab(i, "text").strip() == name:
            nb.select(i)
            return


def main():
    ps.Mascot, ps.TrafficTab = Mascot6, TrafficTab6  # v5's window now builds the upgraded pieces
    root = tk.Tk()
    app = ps.App(root)
    root.title("PortScope 6")
    prog, mascot, nb = app.prog, app.mascot, app.nb

    ble = BleTab(nb, mascot, prog)
    nb.insert(3, ble, text="  Bluetooth  ")
    missions = MissionsTab(nb, mascot, prog, lambda name: go_tab(nb, name))
    nb.add(missions, text="  Missions  ")
    nb.bind("<<NotebookTabChanged>>", lambda e: missions.announce() if nb.select() == str(missions) else None, add="+")

    orig_scan = app.scan_device

    def scan_device(ip):
        prog.add("map_scans")
        orig_scan(ip)

    app.devices.on_scan = scan_device

    # Rusty's wardrobe menu
    ward = EXTRAS.data["wardrobe"]
    for slot in WARDROBE:
        req = next((r for n, r, _ in WARDROBE[slot] if n == ward[slot]), None)
        if ward[slot] not in [n for n, _, _ in WARDROBE[slot]] or (req and not req(prog)):
            ward[slot] = WARDROBE[slot][0][0]
        mascot.outfit[slot] = ward[slot]
    mascot.set_level(prog.level())
    menubar = root.nametowidget(root.cget("menu"))
    wm = tk.Menu(menubar, tearoff=0, bg=PANEL, fg=FG, activebackground=ACCENT, activeforeground=DARK,
                 relief="flat", selectcolor=ACCENT)
    svars = {s: tk.StringVar(value=ward[s]) for s in WARDROBE}

    def wear(slot):
        ward[slot] = svars[slot].get()
        EXTRAS.save()
        mascot.wear(slot, ward[slot])
        prog.add("outfits")

    entries = []
    for slot, title in (("hat", "HAT"), ("face", "FACE"), ("neck", "NECK")):
        wm.add_command(label=title, state="disabled")
        for name, req, txt in WARDROBE[slot]:
            wm.add_radiobutton(label=name, variable=svars[slot], value=name, command=lambda s=slot: wear(s))
            entries.append((wm.index("end"), name, req, txt))

    def refresh_wardrobe():
        for idx, name, req, txt in entries:
            ok = req is None or req(prog)
            wm.entryconfig(idx, state="normal" if ok else "disabled", label=name if ok else f"{name}  (unlocks: {txt})")

    wm.configure(postcommand=refresh_wardrobe)
    menubar.insert_cascade(2, label="Wardrobe", menu=wm)

    for i in range(8):
        root.bind_all(f"<Control-Key-{i + 1}>", lambda e, i=i: nb.select(i))
    mascot.say("PortScope 6! New: Bluetooth, missions, replay, favorites and a wardrobe. Try the Missions tab!",
               "happy", 10)
    root.mainloop()


if __name__ == "__main__":
    main()#!/usr/bin/env python3
"""PortScope 6: builds on PortScope 5 and adds a Bluetooth LE sniffer tab, missions, packet replay,
filter favorites and Rusty's wardrobe.

Needs portscope5.py in the same folder.   Run:  python3 portscope6.py
For packet and Bluetooth capture:  sudo -E python3 portscope6.py
Only scan or watch networks and devices you own or have permission to test.
"""
import csv
import json
import math
import os
import queue
import random
import socket
import struct
import threading
import time
import tkinter as tk
from collections import deque
from tkinter import filedialog, messagebox, simpledialog, ttk

try:
    import portscope5 as ps
    from portscope5 import *  # reuse everything from v5
except ImportError:
    raise SystemExit("PortScope 6 builds on PortScope 5. Put portscope5.py in the same folder as this file.")

# ---------------------------------------------------------------- extend v5's data in place
ps.BADGES.extend([
    ("blenew", "Bluetooth Beginner", "Spot 5 Bluetooth devices", "bronze", "ble_devices", 5),
    ("airwaves", "Airwave Surfer", "Spot 50 Bluetooth devices", "silver", "ble_devices", 50),
    ("beacon", "Beacon Hunter", "Find a beacon (iBeacon or Eddystone)", "silver", "beacons", 1),
    ("heart", "Heartbeat Spotter", "Find a heart-rate device", "bronze", "hr_devices", 1),
    ("blesave", "Radio Archivist", "Save 3 Bluetooth captures", "bronze", "ble_saves", 3),
    ("timetrav", "Time Traveler", "Replay 5 captures", "bronze", "replays", 5),
    ("curator", "Filter Curator", "Save 5 favorite filters", "bronze", "fav_saved", 5),
    ("agent", "Rookie Agent", "Finish 3 missions", "bronze", "missions_done", 3),
    ("foxagent", "Fox Agent", "Finish all 8 missions", "gold", "missions_done", 8),
    ("fashion", "Fashion Fox", "Change Rusty's outfit 10 times", "bronze", "outfits", 10),
])
ps.BY_STAT.clear()
for _b in ps.BADGES:
    ps.BY_STAT.setdefault(_b[4], []).append(_b)
ps.DAILY.extend([
    ("ble10", "Spot 10 Bluetooth devices", "ble_devices", 10, 40),
    ("replay1", "Replay a capture", "replays", 1, 30),
    ("fav1", "Save a favorite filter", "fav_saved", 1, 30),
])
ps.DAILY_BY_ID.update({d[0]: d for d in ps.DAILY})
ps.QUIZ.extend([
    ("What does BLE stand for?", ["Bluetooth Low Energy", "Big Little Ethernet", "Binary Link Encoder",
                                  "Basic Local Exchange"], 0,
     "BLE is the low-power flavor of Bluetooth used by fitness bands, tags and sensors."),
    ("What is a BLE advertisement?", ["A tiny broadcast saying 'I'm here!'", "A pop-up ad", "A password",
                                      "A video stream"], 0, "Devices shout short packets so nearby scanners can find them."),
    ("Bluetooth is named after...", ["A Viking king", "A blue tooth", "A tech CEO", "A Greek god"], 0,
     "Harald 'Bluetooth' Gormsson united Denmark, and the tech unites devices."),
    ("Why do phones change their Bluetooth address?", ["So they can't be tracked easily", "They get bored",
                                                       "To save battery only", "Because of bugs"], 0,
     "Random private addresses rotate to make tracking harder."),
    ("Which signal is stronger?", ["-50 dBm", "-90 dBm", "They're equal", "It depends on the color"], 0,
     "Closer to zero is stronger, so -50 beats -90."),
])
ps.JOKES.extend([
    "Bluetooth is named after a Viking king. He united tribes. Gadgets united!",
    "Why was the BLE beacon lonely? Nobody ever connected.",
    "I tried to whisper to a Bluetooth gadget. It just kept advertising.",
])
ps.SAY.update({
    "ble_on": ["Bluetooth antennas up! Listening for tiny shouts from gadgets.",
               "Scanning the airwaves. Every gadget is shouting 'I'm here!'"],
    "ble_demo": ["Practice mode! These gadgets are pretend, but the adverts are real-shaped.",
                 "Pretend gadgets incoming! Perfect for learning without any hardware."],
    "ble_first": ["A Bluetooth gadget! It's shouting 'I'm here!' into the air.",
                  "Found one! Click it and I'll take its advert apart."],
    "replay": ["Rewinding the tape! Watch the packets fly.", "Time machine engaged!"],
    "replay_done": ["That's the whole tape! Want to see it faster?", "Replay complete. Popcorn?"],
    "fav": ["Favorite saved! Smart foxes keep good filters handy.", "Bookmarked! Future you says thanks."],
    "wear": ["Ooh, fancy!", "Looking sharp!", "Is it a hat? Is it a crown? It's Rusty!"],
})

# ---------------------------------------------------------------- saved extras (favorites, outfit, missions)
HATS = ["Auto (crown at level 8)", "Top hat", "Wizard hat", "Party hat", "No hat"]
FACES = ["None", "Shades", "Eyepatch", "Monocle"]
NECKS = ["Auto (scarf at level 2)", "Bow tie", "No scarf"]
WARDROBE = {
    "hat": [(HATS[0], None, ""), (HATS[1], lambda p: p.level() >= 3, "level 3"),
            (HATS[2], lambda p: p.level() >= 9, "level 9"),
            (HATS[3], lambda p: p.stats["missions_done"] >= 1, "finish a mission"), (HATS[4], None, "")],
    "face": [(FACES[0], None, ""), (FACES[1], lambda p: p.level() >= 4, "level 4"),
             (FACES[2], lambda p: p.level() >= 10, "level 10"),
             (FACES[3], lambda p: p.level() >= 11, "level 11")],
    "neck": [(NECKS[0], None, ""), (NECKS[1], lambda p: p.level() >= 6, "level 6"), (NECKS[2], None, "")],
}


class Extras:
    FILE = os.path.expanduser("~/.portscope6.json")

    def __init__(self):
        self.data = {
            "favs": [{"name": "Web only", "filter": "web"}, {"name": "DNS lookups", "filter": "dns"},
                     {"name": "Quiet network", "filter": "not arp and not icmp"}],
            "wardrobe": {"hat": HATS[0], "face": FACES[0], "neck": NECKS[0]},
            "missions": {"active": "m1", "done": [], "base": None},
        }
        try:
            with open(self.FILE) as f:
                d = json.load(f)
            for k in self.data:
                if isinstance(d.get(k), type(self.data[k])):
                    self.data[k] = d[k]
        except (OSError, ValueError, TypeError):
            pass
        for slot, default in (("hat", HATS[0]), ("face", FACES[0]), ("neck", NECKS[0])):
            self.data["wardrobe"].setdefault(slot, default)
        for k, v in (("active", None), ("done", []), ("base", None)):
            self.data["missions"].setdefault(k, v)

    def save(self):
        try:
            with open(self.FILE, "w") as f:
                json.dump(self.data, f)
            own(self.FILE)
        except OSError:
            pass


EXTRAS = Extras()


# ---------------------------------------------------------------- Bluetooth LE: parsing
COMPANIES = {0x004C: "Apple", 0x0006: "Microsoft", 0x0075: "Samsung", 0x00E0: "Google", 0x0059: "Nordic Semiconductor",
             0x0087: "Garmin", 0x000D: "Texas Instruments", 0x02E5: "Espressif", 0x038F: "Xiaomi", 0x0499: "Ruuvi",
             0x0171: "Amazon", 0x0157: "Huami", 0xFFFF: "Test ID (not a real company)"}
COMPANY_KIND = {0x004C: "Apple device", 0x0006: "Windows device", 0x0075: "Samsung device", 0x00E0: "Google device",
                0x0087: "Garmin gadget", 0x038F: "Xiaomi gadget", 0x0157: "Fitness band", 0x02E5: "DIY gadget (ESP32)",
                0x0059: "Dev-kit gadget", 0x0499: "Weather tag", 0x0171: "Amazon device"}
UUIDS = {0x1800: "Generic Access", 0x1801: "Generic Attribute", 0x1802: "Immediate Alert", 0x1803: "Link Loss",
         0x1804: "TX Power", 0x1805: "Current Time", 0x1809: "Health Thermometer", 0x180A: "Device Information",
         0x180D: "Heart Rate", 0x180F: "Battery", 0x1810: "Blood Pressure", 0x1812: "Human Interface Device",
         0x1816: "Cycling Speed and Cadence", 0x1818: "Cycling Power", 0x1819: "Location and Navigation",
         0x181A: "Environmental Sensing", 0xFEAA: "Eddystone beacon", 0xFE2C: "Google Fast Pair",
         0xFD6F: "Exposure Notification"}
UUID_KIND = {0x180D: "Heart-rate monitor", 0x1812: "Keyboard / mouse", 0x181A: "Environment sensor",
             0x1816: "Bike sensor", 0x1818: "Bike power meter", 0x1809: "Thermometer",
             0x1810: "Blood-pressure monitor", 0xFE2C: "Fast Pair gadget", 0xFD6F: "Exposure-notification beacon"}
EVT_NAMES = {0: "Connectable", 1: "Directed", 2: "Scannable", 3: "Broadcast only", 4: "Scan response"}
EVT_NOTES = {"Connectable": "Other devices may connect to it.", "Broadcast only": "It only shouts; it can't be connected to.",
             "Scannable": "It answers when asked for more info.", "Scan response": "Extra info sent when a scanner asked.",
             "Directed": "Aimed at one specific device."}
ADDR_NOTES = {"public": "A fixed address from the manufacturer, like a serial number.",
              "random static": "Random, but it stays the same until the device restarts.",
              "random private": "Changes every few minutes so phones can't be followed easily.",
              "random private (anonymous)": "A throwaway address that changes often, for privacy."}
BLE_EXPLAIN = {
    "iBeacon": "iBeacon: a tiny tag that shouts an ID number so apps know they're near a shop display or exhibit.",
    "Eddystone": "Eddystone: Google's beacon format. Some beacons point your phone to a web page!",
    "Heart-rate monitor": "A heart-rate monitor, shouting its service so fitness apps can find it.",
    "Apple device": "Apple gadgets send privacy-friendly messages and change their address often so they can't be tracked.",
    "Windows device": "Windows PCs send little 'nearby sharing' beacons.",
    "Keyboard / mouse": "Keyboards and mice use Bluetooth LE's HID service to talk to computers.",
    "Environment sensor": "Environment sensors share temperature, humidity and air pressure.",
    "Unknown gadget": "No name and no clues. Many gadgets stay anonymous on purpose.",
}
EDDY_EXP = {0: ".com/", 1: ".org/", 2: ".edu/", 3: ".net/", 4: ".info/", 5: ".biz/", 6: ".gov/",
            7: ".com", 8: ".org", 9: ".edu", 10: ".net", 11: ".info", 12: ".biz", 13: ".gov"}
BLE_HELP = ("Bluetooth scanning needs two things: a Bluetooth adapter that Linux can see, and extra permission "
            "(start with: sudo -E python3 portscope6.py).\n\nOn many Chromebooks the Linux container can't see the "
            "built-in Bluetooth. A USB Bluetooth dongle shared with Linux (Settings > Advanced > Developers > Linux > "
            "Manage USB devices) might work.\n\nDetails: ")


def parse_ad(data):
    out, i = [], 0
    while i < len(data):
        ln = data[i]
        if ln == 0 or i + 1 + ln > len(data):
            break
        out.append((data[i + 1], bytes(data[i + 2:i + 1 + ln])))
        i += 1 + ln
    return out


def addr_kind(addr, atype):
    if atype == 0:
        return "public"
    if atype == 1:
        return {3: "random static", 1: "random private", 0: "random private (anonymous)"}.get(
            int(addr[:2], 16) >> 6, "random")
    return f"type {atype}"


def ble_kind(r):
    if r["beacon"]:
        return r["beacon"]
    for u in r["uuids"] + [u for u, _ in r["svc"]]:
        if u in UUID_KIND:
            return UUID_KIND[u]
    if r["company"] in COMPANY_KIND:
        return COMPANY_KIND[r["company"]]
    return "Named gadget" if r["name"] else "Unknown gadget"


def decode_adv(addr, atype, evt, data, rssi):
    r = {"addr": addr, "atype": addr_kind(addr, atype), "evt": EVT_NAMES.get(evt, str(evt)), "rssi": rssi,
         "data": data, "name": "", "uuids": [], "svc": [], "company": None, "mfr": b"", "beacon": "",
         "structs": parse_ad(data)}
    for t, d in r["structs"]:
        if t in (0x08, 0x09):
            r["name"] = d.decode("utf-8", "replace")
        elif t in (0x02, 0x03):
            r["uuids"] += [int.from_bytes(d[i:i + 2], "little") for i in range(0, len(d) - 1, 2)]
        elif t == 0x16 and len(d) >= 2:
            r["svc"].append((int.from_bytes(d[:2], "little"), d[2:]))
        elif t == 0xFF and len(d) >= 2:
            r["company"], r["mfr"] = int.from_bytes(d[:2], "little"), d[2:]
    if r["company"] == 0x004C and r["mfr"][:2] == b"\x02\x15" and len(r["mfr"]) >= 23:
        r["beacon"] = "iBeacon"
    elif 0xFEAA in r["uuids"] or any(u == 0xFEAA for u, _ in r["svc"]):
        r["beacon"] = "Eddystone"
    r["kind"] = ble_kind(r)
    return r


def parse_adv_report(pkt):
    """Turn a raw HCI event (starting with the 0x04 type byte) into a list of advert dicts."""
    out = []
    if len(pkt) < 6 or pkt[0] != 4 or pkt[1] != 0x3E:
        return out
    params = pkt[3:3 + pkt[2]]
    if len(params) < 2 or params[0] != 0x02:
        return out
    pos = 2
    for _ in range(params[1]):
        if pos + 10 > len(params):
            break
        evt, atype, ln = params[pos], params[pos + 1], params[pos + 8]
        if pos + 10 + ln > len(params):
            break
        addr = ":".join(f"{b:02X}" for b in params[pos + 2:pos + 8][::-1])
        rssi = params[pos + 9 + ln]
        out.append(decode_adv(addr, atype, evt, bytes(params[pos + 9:pos + 9 + ln]),
                              rssi - 256 if rssi > 127 else rssi))
        pos += 10 + ln
    return out


def est_dist(rssi, cal=None):
    cal = -59 if cal is None else cal
    return max(0.1, min(100.0, 10 ** ((cal - rssi) / 20)))


def kind_color(kind):
    if kind in ("iBeacon", "Eddystone"):
        return PURP
    if kind in ("Heart-rate monitor", "Fitness band", "Blood-pressure monitor", "Thermometer"):
        return PINK
    if kind.endswith("device"):
        return OPEN
    return DIM if kind == "Unknown gadget" else ACCENT


def eddystone(d):
    if not d:
        return ["Empty frame"]
    if d[0] == 0x10 and len(d) >= 3:
        url = {0: "http://www.", 1: "https://www.", 2: "http://", 3: "https://"}.get(d[2], "")
        url += "".join(EDDY_EXP.get(b, chr(b) if 32 <= b < 127 else "") for b in d[3:])
        return ["Frame: URL", f"Link: {url}", "A beacon that points your phone to a web page."]
    if d[0] == 0x00:
        return ["Frame: UID (an ID number for the beacon)"]
    if d[0] == 0x20:
        return ["Frame: TLM (battery and temperature telemetry)"]
    return [f"Frame type 0x{d[0]:02X}"]


def describe_ad(r):
    L = []
    for t, d in r["structs"]:
        if t == 0x01 and d:
            bits = [n for b, n in ((1, "limited discoverable"), (2, "discoverable by everyone"),
                                   (4, "classic Bluetooth not supported"), (8, "also speaks classic Bluetooth"))
                    if d[0] & b]
            L.append((f"Flags: 0x{d[0]:02X}", ["Tells scanners how to treat this device.",
                                               ", ".join(bits) or "no special flags"]))
        elif t in (0x08, 0x09):
            L.append(("Name: " + d.decode("utf-8", "replace"),
                      ["The name the device shouts out." + (" (shortened)" if t == 0x08 else "")]))
        elif t in (0x02, 0x03):
            us = [int.from_bytes(d[i:i + 2], "little") for i in range(0, len(d) - 1, 2)]
            L.append(("Services: " + ", ".join(f"0x{u:04X}" for u in us),
                      [f"0x{u:04X}: {UUIDS.get(u, 'a vendor or standard service')}" for u in us]))
        elif t == 0x0A and d:
            L.append((f"TX power: {d[0] - 256 if d[0] > 127 else d[0]} dBm", ["How loudly the device says it shouts."]))
        elif t == 0x16 and len(d) >= 2:
            u = int.from_bytes(d[:2], "little")
            L.append((f"Service data: 0x{u:04X} ({UUIDS.get(u, 'vendor service')})",
                      eddystone(d[2:]) if u == 0xFEAA else [f"Data: {d[2:].hex()}"]))
        elif t == 0xFF and len(d) >= 2:
            c, m = int.from_bytes(d[:2], "little"), d[2:]
            cname = COMPANIES.get(c) or f"company 0x{c:04X}"
            lines = [f"Data: {m.hex()}"]
            if r["beacon"] == "iBeacon":
                lines = [f"UUID: {m[2:18].hex()}",
                         f"Major {int.from_bytes(m[18:20], 'big')}, minor {int.from_bytes(m[20:22], 'big')}",
                         "An iBeacon: apps use the UUID, major and minor to know which beacon is nearby."]
            elif c == 0x004C:
                lines.append("Apple's Continuity messages (phones, watches, AirPods) use this.")
            L.append((f"Manufacturer: {cname}", lines))
        else:
            L.append((f"Type 0x{t:02X}: {d.hex()[:40]}", ["An advert field I don't decode yet."]))
    return L


# ---------------------------------------------------------------- Bluetooth LE: capture
def hci_cmd(opcode, params=b""):
    return struct.pack("<BHB", 0x01, opcode, len(params)) + params


class BleScanner(threading.Thread):
    """Listens for BLE adverts through a raw HCI socket (Linux, needs sudo and a Bluetooth adapter)."""

    def __init__(self, out, dev=0, active=False):
        super().__init__(daemon=True)
        self.out, self.halt, self.active = out, threading.Event(), active
        self.sock = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_RAW, socket.BTPROTO_HCI)
        try:
            self.sock.bind((dev,))
            flt = struct.pack("<IIIH2x", 1 << 4, 0xFFFFFFFF, 0xFFFFFFFF, 0)
            self.sock.setsockopt(getattr(socket, "SOL_HCI", 0), getattr(socket, "HCI_FILTER", 2), flt)
        except OSError:
            self.sock.close()
            raise
        self.sock.settimeout(0.5)

    def run(self):
        try:
            self.sock.send(hci_cmd(0x200B, struct.pack("<BHHBB", 1 if self.active else 0, 16, 16, 0, 0)))
            self.sock.send(hci_cmd(0x200C, b"\x01\x00"))
        except OSError as e:
            self.out.put(("error", str(e)))
            self.sock.close()
            return
        while not self.halt.is_set():
            try:
                pkt = self.sock.recv(300)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(pkt) < 4 or pkt[0] != 4:
                continue
            if pkt[1] == 0x0E and len(pkt) >= 7 and pkt[4:6] in (b"\x0b\x20", b"\x0c\x20") and pkt[6] != 0:
                self.out.put(("error", f"The adapter refused to scan (status 0x{pkt[6]:02x}). "
                                       "Is it turned on, or is another program scanning?"))
                break
            reports = parse_adv_report(pkt)
            if reports:
                self.out.put((time.time(), pkt, reports))
        try:
            self.sock.send(hci_cmd(0x200C, b"\x00\x00"))
        except OSError:
            pass
        self.sock.close()


def ad(t, payload):
    return bytes([len(payload) + 1, t]) + payload


def build_adv_event(addr, atype, evt, data, rssi):
    a = bytes(int(x, 16) for x in addr.split(":"))[::-1]
    params = bytes([0x02, 1, evt, atype]) + a + bytes([len(data)]) + data + bytes([rssi & 0xFF])
    return bytes([0x04, 0x3E, len(params)]) + params


def demo_devices():
    fl = ad(0x01, b"\x06")
    uuid = bytes.fromhex("FA570E7A5E1B4E3F9D0E2C8B1A6C0042")
    return [
        {"addr": "C4:7F:00:51:AA:01", "atype": 1, "evt": 0, "rssi": -46, "rate": 0.7,
         "data": fl + ad(0x09, b"Rusty's Tag") + ad(0x0A, b"\x04")},
        {"addr": "E2:11:90:3C:5D:7B", "atype": 1, "evt": 0, "rssi": -63, "rate": 0.5,
         "data": fl + ad(0x03, b"\x0d\x18") + ad(0x09, b"Pulse Band") + ad(0xFF, b"\x87\x00\x01\x02")},
        {"addr": "D9:42:6E:00:13:99", "atype": 1, "evt": 3, "rssi": -71, "rate": 0.4,
         "data": fl + ad(0xFF, b"\x4c\x00\x02\x15" + uuid + struct.pack(">HH", 1, 42) + b"\xc5")},
        {"addr": "F0:0D:AA:21:C3:08", "atype": 1, "evt": 3, "rssi": -78, "rate": 0.3,
         "data": ad(0x03, b"\xaa\xfe") + ad(0x16, b"\xaa\xfe\x10\xe4\x03foxes\x07")},
        {"addr": "5A:3E:81:C9:04:62", "atype": 1, "evt": 0, "rssi": -58, "rate": 0.6,
         "data": ad(0x01, b"\x1a") + ad(0xFF, b"\x4c\x00\x10\x05\x01\x18\x2e\x41\x9f")},
        {"addr": "00:1A:7D:DA:71:13", "atype": 0, "evt": 0, "rssi": -82, "rate": 0.3,
         "data": fl + ad(0x03, b"\x12\x18") + ad(0x09, b"Foxboard")},
        {"addr": "C8:2E:18:77:0B:AD", "atype": 1, "evt": 0, "rssi": -55, "rate": 0.5,
         "data": fl + ad(0x09, b"Lumi Bulb") + ad(0xFF, b"\xe5\x02\x07\x01")},
        {"addr": "F3:5C:20:AB:6E:11", "atype": 1, "evt": 3, "rssi": -88, "rate": 0.25,
         "data": ad(0x03, b"\x1a\x18") + ad(0x09, b"Weather Tag") + ad(0xFF, b"\x99\x04\x05\x12\x34")},
        {"addr": "2B:90:FE:12:77:C0", "atype": 1, "evt": 3, "rssi": -92, "rate": 0.2,
         "data": ad(0xFF, b"\xff\xff\xde\xad\xbe\xef")},
        {"addr": "6D:A2:55:19:E0:34", "atype": 1, "evt": 0, "rssi": -67, "rate": 0.4,
         "data": fl + ad(0xFF, b"\x06\x00\x01\x09\x20\x02")},
    ]


class BleDemo(threading.Thread):
    """Pretend gadgets for Practice mode. The adverts are built in the real HCI format."""

    def __init__(self, out):
        super().__init__(daemon=True)
        self.out, self.halt = out, threading.Event()
        now = time.time()
        self.devs = [dict(d, away=now + random.uniform(0, 8)) for d in demo_devices()]

    def run(self):
        while not self.halt.is_set():
            now = time.time()
            for d in self.devs:
                if d["away"] > now:
                    continue
                if random.random() < 0.002:  # wanders out of range for a while
                    d["away"] = now + random.uniform(6, 25)
                    continue
                if random.random() < d["rate"]:
                    d["rssi"] = max(-98, min(-35, d["rssi"] + random.gauss(0, 1.8)))
                    pkt = build_adv_event(d["addr"], d["atype"], d["evt"], d["data"], int(d["rssi"]))
                    self.out.put((now, pkt, parse_adv_report(pkt)))
            time.sleep(0.1)


def write_ble_pcap(path, items):
    """Wireshark opens this as Bluetooth HCI packets (link type 201)."""
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 201))
        for ts, raw in items:
            f.write(pcap_record(ts, b"\x00\x00\x00\x01" + raw))
    own(path)


def read_ble_pcap(path):
    with open(path, "rb") as f:
        data = f.read()
    kinds = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
             b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}
    if len(data) < 24 or data[:4] not in kinds:
        raise ValueError("That isn't a classic .pcap file (pcapng isn't supported here).")
    end, res = kinds[data[:4]]
    link = struct.unpack(end + "I", data[20:24])[0] & 0x0FFFFFFF
    if link not in (201, 187):
        raise ValueError("That capture isn't a Bluetooth HCI capture.")
    pos, out = 24, []
    while pos + 16 <= len(data) and len(out) < 20000:
        sec, frac, incl, _ = struct.unpack(end + "IIII", data[pos:pos + 16])
        raw = data[pos + 16:pos + 16 + incl]
        pos += 16 + incl
        if link == 201:
            raw = raw[4:]
        if raw[:1] == b"\x04":
            out.append((sec + frac * res, raw))
    if not out:
        raise ValueError("No Bluetooth events found in that file.")
    return out


def adapters():
    try:
        names = sorted(n for n in os.listdir("/sys/class/bluetooth") if n.startswith("hci"))
    except OSError:
        names = []
    return names or ["hci0"]


def adapter_id(name):
    try:
        return int(name[3:])
    except ValueError:
        return 0


# ---------------------------------------------------------------- Rusty's wardrobe
class Mascot6(ps.Mascot):
    def __init__(self, parent):
        self.cos, self.outfit = {}, {"hat": HATS[0], "face": FACES[0], "neck": NECKS[0]}
        super().__init__(parent)
        c, D, G = self.c, DARK, self.GOLD

        def put(name, item):
            c.move(item, 0, self.off)  # line up with the bobbing fox
            c.itemconfig(item, state="hidden")
            self.cos.setdefault(name, []).append(item)

        put("Top hat", c.create_rectangle(37, 6, 59, 26, fill="#2b2b3a", outline=D))
        put("Top hat", c.create_rectangle(31, 24, 65, 30, fill="#2b2b3a", outline=D))
        put("Top hat", c.create_rectangle(37, 20, 59, 24, fill=STOP, outline=""))
        put("Wizard hat", c.create_polygon(50, 0, 33, 28, 65, 28, fill="#6b4fbb", outline=D))
        put("Wizard hat", c.create_oval(27, 24, 71, 33, fill="#6b4fbb", outline=D))
        put("Wizard hat", c.create_text(47, 18, text="★", fill=YEL, font=("TkDefaultFont", 8)))
        put("Party hat", c.create_polygon(48, 8, 39, 30, 57, 30, fill=PINK, outline=D))
        put("Party hat", c.create_polygon(44, 20, 52, 20, 54, 26, 42, 26, fill=YEL, outline=""))
        put("Party hat", c.create_oval(44, 3, 52, 11, fill=YEL, outline=""))
        put("Shades", c.create_rectangle(26, 42, 43, 58, fill=D, outline="#44475a"))
        put("Shades", c.create_rectangle(53, 42, 70, 58, fill=D, outline="#44475a"))
        put("Shades", c.create_line(43, 49, 53, 49, width=3, fill=D))
        put("Shades", c.create_line(29, 46, 33, 46, fill="white"))
        put("Shades", c.create_line(56, 46, 60, 46, fill="white"))
        put("Eyepatch", c.create_oval(27, 41, 41, 58, fill=D, outline=""))
        put("Eyepatch", c.create_line(27, 46, 16, 38, width=2, fill=D))
        put("Eyepatch", c.create_line(41, 45, 74, 34, width=2, fill=D))
        put("Monocle", c.create_oval(52, 40, 72, 60, outline=G, width=2))
        put("Monocle", c.create_line(70, 58, 78, 78, fill=G))
        put("Bow tie", c.create_polygon(48, 82, 36, 76, 36, 90, fill=PINK, outline=D))
        put("Bow tie", c.create_polygon(48, 82, 60, 76, 60, 90, fill=PINK, outline=D))
        put("Bow tie", c.create_oval(44, 79, 52, 87, fill="#c2468f", outline=D))
        self.refresh_costume()

    def set_level(self, lv):
        super().set_level(lv)
        self.refresh_costume()

    def refresh_costume(self):
        if not self.cos:
            return
        c, want = self.c, set(self.outfit.values())
        for name, items in self.cos.items():
            for it in items:
                c.itemconfig(it, state="normal" if name in want else "hidden")
        if not self.outfit["hat"].startswith("Auto"):
            c.itemconfig(self.crown, state="hidden")
        if not self.outfit["neck"].startswith("Auto"):
            c.itemconfig(self.scarf, state="hidden")

    def wear(self, slot, name, speak=True):
        self.outfit[slot] = name
        self.set_level(self.level)
        if speak:
            self.say(line("wear"), "happy", 4)


# ---------------------------------------------------------------- replay and favorites for Watch traffic
def way_of(p):
    a, b = where(p["src"]), where(p["dst"])
    if a == "home network" and b == "internet":
        return "sent"
    if a == "internet" and b == "home network":
        return "got"
    return "local"


class TrafficTab6(ps.TrafficTab):
    SPEEDS = {"0.5x": 0.5, "1x": 1, "2x": 2, "5x": 5, "Max": 50}

    def __init__(self, parent, mascot, prog, cap):
        self.rp = None
        super().__init__(parent, mascot, prog, cap)
        bar = tk.Frame(self, bg=BG)
        bar.pack(fill="x", pady=(0, 4), before=self.fun_frame)
        button(bar, "★ Save filter", self.save_favorite, PANEL, YEL, tip="Keep the current filter as a favorite").pack(side="left")
        self.fav_mb = tk.Menubutton(bar, text="Favorites ▾", bg=PANEL, fg=FG, activebackground="#34374b",
                                    activeforeground=FG, relief="flat", padx=12, pady=4, cursor="hand2",
                                    font=("TkDefaultFont", 10, "bold"))
        self.fav_menu = tk.Menu(self.fav_mb, tearoff=0, bg=PANEL, fg=FG, activebackground=ACCENT,
                                activeforeground=DARK)
        self.fav_mb["menu"] = self.fav_menu
        self.fav_mb.pack(side="left", padx=6)
        self.rebuild_favs()
        tk.Frame(bar, bg="#34374b", width=2, height=22).pack(side="left", padx=12)
        self.rp_btn = button(bar, "▶ Replay", self.toggle_replay, tip="Watch the capture play back as moving packets")
        self.rp_btn.pack(side="left")
        button(bar, "■", self.stop_replay, PANEL, FG, tip="Stop replay").pack(side="left", padx=4)
        self.speed = tk.StringVar(value="1x")
        ttk.Combobox(bar, textvariable=self.speed, values=list(self.SPEEDS), width=5, state="readonly").pack(side="left")
        self.rp_bar = ttk.Progressbar(bar, mode="determinate", length=160, maximum=100,
                                      style="Scan.Horizontal.TProgressbar")
        self.rp_bar.pack(side="left", padx=8)
        self.rp_lbl = tk.Label(bar, text="", bg=BG, fg=DIM)
        self.rp_lbl.pack(side="left")

    # ---- favorites
    def rebuild_favs(self):
        m = self.fav_menu
        m.delete(0, "end")
        for f in EXTRAS.data["favs"]:
            m.add_command(label=f"{f['name']}    {f['filter']}", command=lambda s=f["filter"]: self.use_fav(s))
        m.add_separator()
        m.add_command(label="Manage favorites...", command=self.manage_favs)

    def use_fav(self, flt):
        self.fvar.set(flt)
        self.apply_filter()

    def save_favorite(self):
        text, favs = self.fvar.get().strip(), EXTRAS.data["favs"]
        if not text:
            self.mascot.say("Type a filter first, then I'll keep it safe!", "idle", 5)
            return
        try:
            compile_filter(text)
        except ValueError:
            self.mascot.say(line("badfilter"), "idle", 6)
            return
        if any(f["filter"] == text for f in favs):
            self.mascot.say("That one's already a favorite!", "idle", 5)
            return
        name = simpledialog.askstring("Name your favorite", "Give this filter a name:", initialvalue=text, parent=self)
        if not name:
            return
        favs.append({"name": name.strip()[:30], "filter": text})
        EXTRAS.save()
        self.rebuild_favs()
        self.mascot.say(line("fav"), "happy", 6)
        self.prog.add("fav_saved")
        self.prog.gain(5)

    def manage_favs(self):
        win = tk.Toplevel(self)
        win.title("Favorite filters")
        win.configure(bg=BG)
        win.geometry("460x320")
        lb = tk.Listbox(win, bg=PANEL, fg=FG, selectbackground="#44475a", bd=0, highlightthickness=0,
                        font=("TkDefaultFont", 11))
        lb.pack(fill="both", expand=True, padx=14, pady=(14, 6))

        def fill():
            lb.delete(0, "end")
            for f in EXTRAS.data["favs"]:
                lb.insert("end", f"{f['name']}   ({f['filter']})")

        def delete():
            sel = lb.curselection()
            if sel:
                del EXTRAS.data["favs"][sel[0]]
                EXTRAS.save()
                fill()
                self.rebuild_favs()

        fill()
        row = tk.Frame(win, bg=BG)
        row.pack(fill="x", padx=14, pady=(0, 14))
        button(row, "Delete selected", delete, STOP).pack(side="left")
        button(row, "Close", win.destroy, PANEL, FG).pack(side="right")

    # ---- replay
    def on_select(self, _=None):
        if self.rp and not self.rp["paused"]:
            return  # the replay is moving the selection itself
        super().on_select(_)

    def toggle(self):
        self.stop_replay()
        super().toggle()

    def open_file(self):
        self.stop_replay()
        super().open_file()

    def toggle_replay(self):
        if self.rp is None:
            self.start_replay()
            return
        self.rp["paused"] = not self.rp["paused"]
        recolor(self.rp_btn, "Resume" if self.rp["paused"] else "Pause")

    def start_replay(self):
        if self.sniffer:
            self.mascot.say("Stop watching first, then I can replay!", "idle", 6)
            return
        items = [it for it in self.cap.pkts if self.fn is None or self.fn(it[2])]
        if len(items) < 2:
            self.mascot.say("Capture or open some packets first, then I can replay them!", "idle", 6)
            return
        times, t, prev = [], 0.0, items[0][0]
        for it in items:  # squash long quiet gaps so the replay stays lively
            t += min(it[0] - prev, 1.0)
            prev = it[0]
            times.append(t)
        self.rp = {"items": items, "times": times, "i": 0, "sim": 0.0, "wall": time.time(), "paused": False}
        self.hw.watching = True
        recolor(self.rp_btn, "Pause")
        self.mascot.base("scan")
        self.mascot.say(line("replay"), "scan", 6)
        self.step_replay()

    def step_replay(self):
        rp = self.rp
        if not rp:
            return
        now, items, n = time.time(), rp["items"], len(rp["items"])
        if not rp["paused"]:
            rp["sim"] += (now - rp["wall"]) * self.SPEEDS.get(self.speed.get(), 1)
        rp["wall"] = now
        sent, last = 0, None
        while rp["i"] < n and rp["times"][rp["i"]] <= rp["sim"]:
            p = items[rp["i"]][2]
            if sent < 8:
                self.hw.send(p["kind"], way_of(p))
                sent += 1
            last = p
            rp["i"] += 1
        if last and self.tree.exists(str(last["no"])):
            self.tree.selection_set(str(last["no"]))
            self.tree.see(str(last["no"]))
        self.rp_bar["value"] = 100 * rp["i"] / n
        self.rp_lbl.configure(text=f"{rp['i']:,}/{n:,}")
        if rp["i"] >= n:
            self.stop_replay(done=True)
            return
        self.after(33, self.step_replay)

    def stop_replay(self, done=False):
        if not self.rp:
            return
        self.rp = None
        recolor(self.rp_btn, "▶ Replay")
        self.hw.watching = bool(self.sniffer)
        self.rp_bar["value"] = 0
        self.rp_lbl.configure(text="")
        self.mascot.base("idle")
        if done:
            self.mascot.say(line("replay_done"), "happy", 7)
            self.prog.add("replays")
            self.prog.gain(10)


# ---------------------------------------------------------------- the Bluetooth tab
class BleTab(tk.Frame):
    COLS = [("name", "Name", 150), ("addr", "Address", 140), ("kind", "Looks like", 150), ("co", "Company", 110),
            ("rssi", "dBm", 50), ("dist", "Distance", 75), ("seen", "Seen", 50), ("ago", "Last", 65)]

    def __init__(self, parent, mascot, prog):
        super().__init__(parent, bg=BG)
        self.mascot, self.prog = mascot, prog
        self.q, self.worker = queue.Queue(), None
        self.devs, self.raws, self.sel = {}, deque(maxlen=20000), None
        self.xp_budget, self.quiet, self.sweep = 30, 0.0, 0.0
        self.practice, self.active = tk.BooleanVar(value=False), tk.BooleanVar(value=False)
        self.search, self.minrssi = tk.StringVar(), tk.IntVar(value=-100)

        top = tk.Frame(self, bg=BG)
        top.pack(fill="x", pady=(10, 4))
        self.btn = button(top, "Start scanning", self.toggle, tip="Listen for Bluetooth LE adverts (needs sudo)")
        self.btn.pack(side="left")
        button(top, "Open...", self.open_file, PANEL, FG, tip="Open a Bluetooth .pcap").pack(side="left", padx=(14, 0))
        button(top, "Save .pcap", self.save_pcap, PANEL, FG, tip="Wireshark can open this").pack(side="left", padx=6)
        button(top, "Export CSV/JSON", self.export, PANEL, FG).pack(side="left")
        button(top, "Clear", self.clear, PANEL, FG).pack(side="left", padx=6)
        check(top, "Practice mode (pretend devices)", self.practice).pack(side="right")
        check(top, "Active scan", self.active).pack(side="right", padx=8)
        names = adapters()
        self.adapter = tk.StringVar(value=names[0])
        ttk.Combobox(top, textvariable=self.adapter, values=names, width=8, state="readonly").pack(side="right")
        tk.Label(top, text="Adapter", bg=BG, fg=DIM).pack(side="right", padx=6)

        fr = tk.Frame(self, bg=BG)
        fr.pack(fill="x", pady=(0, 4))
        tk.Label(fr, text="Search", bg=BG, fg=DIM).pack(side="left")
        ttk.Entry(fr, textvariable=self.search, width=26).pack(side="left", padx=8, ipady=3)
        tk.Label(fr, text="Hide signals weaker than", bg=BG, fg=DIM).pack(side="left", padx=(16, 6))
        tk.Scale(fr, from_=-100, to=-30, orient="horizontal", variable=self.minrssi, length=180, showvalue=False,
                 bg=BG, fg=FG, troughcolor=PANEL, highlightthickness=0, bd=0).pack(side="left")
        self.rssi_lbl = tk.Label(fr, bg=BG, fg=DIM, width=9)
        self.rssi_lbl.pack(side="left")
        self.msg = tk.StringVar(value="Not scanning yet. Press Start scanning, or turn on Practice mode.")
        tk.Label(self, textvariable=self.msg, bg=BG, fg=DIM, anchor="w").pack(fill="x")

        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, pady=(4, 0))
        side = tk.Frame(body, bg=BG)
        side.pack(side="right", padx=(12, 0), anchor="n")
        self.radar = tk.Canvas(side, width=300, height=300, bg=PANEL, highlightthickness=0)
        self.radar.pack()
        self.radar.bind("<Button-1>", self.radar_click)
        self.graph = tk.Canvas(side, width=300, height=100, bg=PANEL, highlightthickness=0)
        self.graph.pack(pady=(6, 0))
        left = tk.Frame(body, bg=BG)
        left.pack(side="left", fill="both", expand=True)
        self.tree = make_tree(left, self.COLS)
        for tag, col in (("beacon", PURP), ("body", PINK), ("named", OPEN), ("other", DIM)):
            self.tree.tag_configure(tag, foreground=col)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)
        df = tk.Frame(left, bg=BG)
        df.pack(fill="x", pady=(6, 0))
        self.hex = tk.Text(df, width=44, height=8, bg=PANEL, fg=OPEN, bd=0, highlightthickness=0,
                           font=("TkFixedFont", 9), state="disabled", wrap="none")
        self.hex.pack(side="right", fill="y")
        self.dtree = ttk.Treeview(df, show="tree", height=8, selectmode="browse")
        self.dtree.pack(side="left", fill="both", expand=True)
        self.dtree.insert("", "end", text="Click a device above to take its advert apart!")
        self.poll()
        self.refresh()
        self.tick()

    # ---- starting and stopping
    def explain_fail(self, why):
        if messagebox.askyesno("Bluetooth not available", BLE_HELP + why + "\n\nTry Practice mode (pretend devices) instead?"):
            self.practice.set(True)
            self.toggle()

    def toggle(self):
        if self.worker:
            self.stop()
            return
        try:
            if self.practice.get():
                w = BleDemo(self.q)
            else:
                w = BleScanner(self.q, adapter_id(self.adapter.get()), self.active.get())
        except PermissionError:
            self.explain_fail("Permission denied. Start PortScope with sudo.")
            return
        except (AttributeError, OSError) as e:
            self.explain_fail(str(e))
            return
        w.start()
        self.worker = w
        recolor(self.btn, "Stop scanning", STOP)
        self.msg.set("Scanning... devices appear as they shout. Click one to take its advert apart.")
        self.mascot.base("scan")
        self.mascot.say(line("ble_demo" if self.practice.get() else "ble_on"), "scan", 8)

    def stop(self):
        if self.worker:
            self.worker.halt.set()
            self.worker = None
        recolor(self.btn, "Start scanning", ACCENT)
        self.mascot.base("idle")
        self.msg.set(f"Stopped. {len(self.devs)} device(s) seen, {len(self.raws):,} adverts recorded.")

    def clear(self):
        self.devs.clear()
        self.raws.clear()
        self.sel = None
        self.tree.delete(*self.tree.get_children())
        self.dtree.delete(*self.dtree.get_children())
        self.dtree.insert("", "end", text="Click a device above to take its advert apart!")
        self.hex.configure(state="normal")
        self.hex.delete("1.0", "end")
        self.hex.configure(state="disabled")
        self.msg.set("Cleared.")

    # ---- incoming adverts
    def poll(self):
        n, adverts = 0, 0
        try:
            while n < 300:
                item = self.q.get_nowait()
                n += 1
                if item[0] == "error":
                    self.stop()
                    self.explain_fail(item[1])
                    continue
                ts, raw, reports = item
                self.raws.append((ts, raw))
                for r in reports:
                    self.see(ts, raw, r)
                adverts += len(reports)
        except queue.Empty:
            pass
        if adverts:
            self.prog.add("ble_adverts", adverts)
        self.after(100, self.poll)

    def see(self, ts, raw, r):
        a = r["addr"]
        d = self.devs.get(a)
        if d is None:
            d = {"addr": a, "atype": r["atype"], "angle": (int(a.replace(":", ""), 16) % 3600) / 3600 * 2 * math.pi,
                 "name": "", "kind": "", "company": "", "hist": deque(maxlen=60), "count": 0, "first": ts,
                 "txcal": None, "xy": (0, 0), "last": ts, "rssi": r["rssi"], "adv": r, "raw": raw}
            self.devs[a] = d
            self.new_device(d, r)
        d["count"] += 1
        d["last"], d["rssi"], d["adv"], d["raw"] = ts, r["rssi"], r, raw
        d["hist"].append(r["rssi"])
        if r["name"]:
            d["name"] = r["name"]
        if r["kind"] not in ("Unknown gadget", "Named gadget") or not d["kind"]:
            d["kind"] = r["kind"]
        if r["company"] is not None:
            d["company"] = COMPANIES.get(r["company"]) or f"0x{r['company']:04X}"
        if r["beacon"] == "iBeacon" and len(r["mfr"]) >= 23:
            v = r["mfr"][22]
            d["txcal"] = v - 256 if v > 127 else v

    def new_device(self, d, r):
        self.prog.add("ble_devices")
        if self.xp_budget > 0:
            self.xp_budget -= 2
            self.prog.gain(2)
        if r["beacon"]:
            self.prog.add("beacons")
        if 0x180D in r["uuids"]:
            self.prog.add("hr_devices")
        now = time.time()
        if now > self.quiet:
            self.quiet = now + 8
            self.mascot.say(line("ble_first") if len(self.devs) == 1 else
                            f"Another one! {r['kind']} spotted. Click it to take its advert apart.", "happy", 6)

    # ---- the table
    def refresh(self):
        now = time.time()
        q, lo = self.search.get().strip().lower(), self.minrssi.get()
        self.rssi_lbl.configure(text=f"{lo} dBm")
        vis = []
        for a, d in self.devs.items():
            ok = d["rssi"] >= lo and (not q or q in f"{d['name']} {a} {d['kind']} {d['company']}".lower())
            exists = self.tree.exists(a)
            if ok and not exists:
                self.tree.insert("", "end", iid=a, values=("",) * 8)
            elif not ok and exists:
                self.tree.delete(a)
            if ok:
                vis.append(d)
                kind = d["kind"]
                tag = ("beacon" if kind in ("iBeacon", "Eddystone") else "body" if kind_color(kind) == PINK
                       else "named" if d["name"] else "other")
                self.tree.item(a, tags=(tag,), values=(
                    d["name"] or "(no name)", a, kind, d["company"] or "-", d["rssi"],
                    f"~{est_dist(d['rssi'], d['txcal']):.1f} m", d["count"], f"{int(now - d['last'])}s ago"))
        vis.sort(key=lambda d: -d["rssi"])
        for i, d in enumerate(vis):
            self.tree.move(d["addr"], "", i)
        self.after(500, self.refresh)

    def on_select(self, _=None):
        sel = self.tree.selection()
        d = self.devs.get(sel[0]) if sel else None
        if not d:
            return
        self.sel = d["addr"]
        r = d["adv"]
        self.dtree.delete(*self.dtree.get_children())
        dist = est_dist(d["rssi"], d["txcal"])
        head = [(f"Address: {d['addr']}", [f"Type: {d['atype']}", ADDR_NOTES.get(d["atype"], "")]),
                ("Signal", [f"Strength: {d['rssi']} dBm (closer to zero is stronger)",
                            f"Rough distance: about {dist:.1f} m. Walls and bodies make this guess very wobbly!"]),
                (f"Advert type: {r['evt']}", [EVT_NOTES.get(r["evt"], "")])] + describe_ad(r)
        for title, lines in head:
            parent = self.dtree.insert("", "end", text=title, open=True)
            for ln in lines:
                if ln:
                    self.dtree.insert(parent, "end", text=ln)
        self.hex.configure(state="normal")
        self.hex.delete("1.0", "end")
        self.hex.insert("end", hexdump(d["raw"]))
        self.hex.configure(state="disabled")
        self.mascot.say(BLE_EXPLAIN.get(d["kind"], "A Bluetooth LE gadget shouting 'I'm here!' so nearby devices can find it."),
                        "happy", 10)

    def radar_click(self, e):
        best, bd = None, 18 ** 2
        for d in self.devs.values():
            dd = (d["xy"][0] - e.x) ** 2 + (d["xy"][1] - e.y) ** 2
            if dd < bd:
                best, bd = d, dd
        if best and self.tree.exists(best["addr"]):
            self.tree.selection_set(best["addr"])
            self.tree.see(best["addr"])

    # ---- radar and signal graph
    @staticmethod
    def rad(dist):
        return min(140, 28 * math.log2(1 + dist))

    def tick(self):
        c, now, small = self.radar, time.time(), ("TkDefaultFont", 8)
        c.delete("all")
        cx = cy = 150
        for dist in (1, 3, 10, 30):
            r = self.rad(dist)
            c.create_oval(cx - r, cy - r, cx + r, cy + r, outline="#34374b")
            c.create_text(cx + 3, cy - r + 7, text=f"{dist} m", fill=DIM, font=small, anchor="w")
        if self.worker:
            self.sweep = (self.sweep + 0.1) % 6.283
            for i in range(14):
                a = self.sweep - i * 0.07
                c.create_line(cx, cy, cx + 145 * math.cos(a), cy + 145 * math.sin(a),
                              fill=mix(ACCENT, PANEL, i / 14), width=2)
        for d in self.devs.values():
            age = now - d["last"]
            if age > 120:
                continue
            r = self.rad(est_dist(d["rssi"], d["txcal"]))
            x, y = cx + r * math.cos(d["angle"]), cy + r * math.sin(d["angle"])
            d["xy"] = (x, y)
            col = kind_color(d["kind"])
            if age > 20:
                col = mix(col, PANEL, min(0.85, (age - 20) / 100))
            if age < 0.8:
                rr = 4 + age * 16
                c.create_oval(x - rr, y - rr, x + rr, y + rr, outline=mix(col, PANEL, age / 0.8))
            c.create_oval(x - 4, y - 4, x + 4, y + 4, fill=col, outline="white" if d["addr"] == self.sel else "")
            if d["addr"] == self.sel or (d["name"] and age < 6):
                c.create_text(x + 7, y - 7, text=d["name"] or d["addr"][-5:], anchor="w", fill=FG, font=small)
        c.create_oval(cx - 5, cy - 5, cx + 5, cy + 5, fill=ACCENT, outline="")
        g = self.graph
        g.delete("all")
        g.create_text(8, 9, anchor="w", fill=DIM, font=small, text="Signal strength (stronger = higher)")
        d = self.devs.get(self.sel)
        if d and len(d["hist"]) > 1:
            pts = []
            for i, v in enumerate(d["hist"]):
                pts += [8 + i * 284 / 59, 92 - (max(-100, min(-30, v)) + 100)]
            g.create_line(*pts, fill=ACCENT, width=2)
            g.create_text(292, 9, anchor="e", fill=FG, font=small, text=f"{d['rssi']} dBm")
        self.after(60, self.tick)

    # ---- files
    def save_pcap(self):
        if not self.raws:
            messagebox.showinfo("Nothing to save", "Scan for some Bluetooth devices first.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".pcap", initialfile="bluetooth.pcap",
                                            filetypes=[("Capture file (.pcap)", "*.pcap")])
        if not path:
            return
        try:
            write_ble_pcap(path, list(self.raws))
        except OSError as e:
            messagebox.showerror("Couldn't save", str(e))
            return
        self.msg.set(f"Saved {len(self.raws):,} adverts to {path}. Wireshark can open it!")
        self.mascot.say("Saved! Open it in Wireshark and look for 'LE Advertising Report' events.", "happy", 8)
        self.prog.add("ble_saves")
        self.prog.gain(20)

    def export(self):
        if not self.devs:
            messagebox.showinfo("Nothing to export", "Scan for some Bluetooth devices first.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv", initialfile="bluetooth_devices.csv",
                                            filetypes=[("Spreadsheet (.csv)", "*.csv"), ("JSON (.json)", "*.json")])
        if not path:
            return
        rows = [{"address": d["addr"], "address_type": d["atype"], "name": d["name"], "looks_like": d["kind"],
                 "company": d["company"], "last_dbm": d["rssi"],
                 "average_dbm": round(sum(d["hist"]) / len(d["hist"]), 1),
                 "rough_distance_m": round(est_dist(d["rssi"], d["txcal"]), 1), "adverts": d["count"]}
                for d in self.devs.values()]
        try:
            with open(path, "w", newline="", encoding="utf-8") as f:
                if path.lower().endswith(".json"):
                    json.dump(rows, f, indent=2)
                else:
                    w = csv.DictWriter(f, fieldnames=list(rows[0]))
                    w.writeheader()
                    w.writerows(rows)
        except OSError as e:
            messagebox.showerror("Couldn't save", str(e))
            return
        own(path)
        self.msg.set(f"Exported {len(rows)} device(s) to {path}")
        self.prog.add("exports")
        self.prog.gain(20)

    def open_file(self):
        path = filedialog.askopenfilename(title="Open a Bluetooth capture", filetypes=OPEN_TYPES)
        if not path:
            return
        try:
            items = read_ble_pcap(path)
        except (OSError, ValueError, struct.error) as e:
            messagebox.showerror("Can't open that file", str(e))
            return
        if self.worker:
            self.stop()
        self.clear()
        for ts, pkt in items:
            self.raws.append((ts, pkt))
            for r in parse_adv_report(pkt):
                self.see(ts, pkt, r)
        now = time.time()
        for d in self.devs.values():
            d["last"] = now
        self.msg.set(f"Opened {os.path.basename(path)}: {len(self.raws):,} adverts from {len(self.devs)} device(s).")
        self.mascot.say(line("opened"), "happy", 8)
        self.prog.add("pcap_opens")
        self.prog.gain(25)


# ---------------------------------------------------------------- guided missions
MISSIONS = [
    {"id": "m1", "name": "First Sniff", "patch": "Sniffer Patch", "xp": 100,
     "story": "Every great fox starts with a sniff. Let's knock on a few doors and see what answers!",
     "steps": [("Run a port scan", "scans", 1, "Open Scan ports and press Scan.", "Scan ports"),
               ("Scan the practice server", "practice", 1, "Press the Practice server button.", "Scan ports"),
               ("Finish one Fox Quiz", "quizzes", 1, "Answer five questions in the Fox quiz tab.", "Fox quiz")]},
    {"id": "m2", "name": "Know Your Neighborhood", "patch": "Map Patch", "xp": 150,
     "story": "Time to meet the neighbors! Let's find the gadgets on your network and poke one politely.",
     "steps": [("Find devices on your network", "devices", 1,
                "Type your home range (like 192.168.1.0/24) and press Find devices.", "Find devices"),
               ("Scan a device from the map", "map_scans", 1, "Double-click a device on the map.", "Find devices"),
               ("Find an open port", "opens", 1, "Scan a device or this computer until a door opens.", "Scan ports")]},
    {"id": "m3", "name": "Packet Detective", "patch": "Detective Patch", "xp": 150,
     "story": "Packets leave clues everywhere. Let's collect some and take them apart, layer by layer.",
     "steps": [("Watch 200 packets", "packets", 200, "Start watching (run with sudo) and browse a website.", "Watch traffic"),
               ("Take apart 5 packets", "inspects", 5, "Click packets to see their layers.", "Watch traffic"),
               ("Spot a DNS lookup", "dns", 1, "Open a new website while watching.", "Watch traffic")]},
    {"id": "m4", "name": "Filter Wizard Training", "patch": "Wizard Patch", "xp": 200,
     "story": "Wizards don't search through every packet. They cast filters. Ready for some spells?",
     "steps": [("Use 3 filters", "filters", 3, "Try dns, then tcp, then not arp.", "Watch traffic"),
               ("Save a favorite filter", "fav_saved", 1, "Press the ★ Save filter button.", "Watch traffic"),
               ("Follow a conversation", "follows", 1, "Select a TCP packet and press Follow conversation.", "Watch traffic")]},
    {"id": "m5", "name": "Time Capsule", "patch": "Capsule Patch", "xp": 250,
     "story": "Captures are time machines. Let's save one, open one, and watch history replay.",
     "steps": [("Save a capture file", "pcap_saves", 1, "Press Save / convert in Watch traffic.", "Watch traffic"),
               ("Open a capture file", "pcap_opens", 1, "Press Open and pick a .pcap.", "Watch traffic"),
               ("Replay a capture", "replays", 1, "Press ▶ Replay and watch it play.", "Watch traffic")]},
    {"id": "m6", "name": "Bluetooth Safari", "patch": "Safari Patch", "xp": 250,
     "story": "The air is full of tiny whispers. Let's go on a safari and spot some Bluetooth gadgets!",
     "steps": [("Collect 25 Bluetooth adverts", "ble_adverts", 25, "Start scanning (Practice mode works!).", "Bluetooth"),
               ("Spot 5 Bluetooth devices", "ble_devices", 5, "Wait for more gadgets to show up.", "Bluetooth"),
               ("Save a Bluetooth capture", "ble_saves", 1, "Press Save .pcap.", "Bluetooth")]},
    {"id": "m7", "name": "Fox Scholar", "patch": "Scholar Patch", "xp": 300,
     "story": "Knowledge is the best tool in the kit. Let's see what you've learned!",
     "steps": [("Finish 3 quizzes", "quizzes", 3, "Play the Fox quiz three times.", "Fox quiz"),
               ("Get 5 out of 5", "perfect", 1, "Take your time and ace one!", "Fox quiz"),
               ("View capture stats twice", "stats_views", 2, "Open Stats with some packets loaded.", "Stats")]},
    {"id": "m8", "name": "Master of the Wire", "patch": "Master Patch", "xp": 500,
     "story": "The final mission. Show the wire who's boss!",
     "steps": [("Reach level 8", "level", 8, "Keep earning XP from everything you do.", "Rewards", True),
               ("Earn 12 trophies", "trophies", 12, "Check the Rewards tab for ideas.", "Rewards", True),
               ("Finish 4 daily challenges", "dailies", 4, "Daily challenges live in Rewards.", "Rewards")]},
]
MISSION_BY_ID = {m["id"]: m for m in MISSIONS}


class MissionsTab(tk.Frame):
    def __init__(self, parent, mascot, prog, go_tab):
        super().__init__(parent, bg=BG)
        self.mascot, self.prog, self.go_tab = mascot, prog, go_tab
        self.st = EXTRAS.data["missions"]
        if self.st.get("active") and not self.st.get("base"):
            self.st["base"] = dict(prog.stats)
        self.view = self.st.get("active") or MISSIONS[-1]["id"]
        head = tk.Frame(self, bg=BG)
        head.pack(fill="x", pady=(14, 6))
        tk.Label(head, text="Missions with Rusty", bg=BG, fg=ACCENT, font=("TkDefaultFont", 12, "bold")).pack(side="left")
        self.count = tk.Label(head, bg=BG, fg=YEL)
        self.count.pack(side="right")
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True)
        left = tk.Frame(body, bg=BG)
        left.pack(side="left", fill="y")
        self.tree = make_tree(left, [("m", "Mission", 210), ("s", "Status", 80), ("r", "Reward", 80)],
                              fill="y", expand=False)
        for tag, col in (("done", YEL), ("active", ACCENT), ("locked", DIM)):
            self.tree.tag_configure(tag, foreground=col)
        for m in MISSIONS:
            self.tree.insert("", "end", iid=m["id"], values=("", "", ""))
        self.tree.bind("<<TreeviewSelect>>", self.on_pick)
        right = tk.Frame(body, bg=PANEL, padx=20, pady=16)
        right.pack(side="left", fill="both", expand=True, padx=(12, 0))
        self.title = tk.Label(right, bg=PANEL, fg=FG, anchor="w", font=("TkDefaultFont", 15, "bold"))
        self.title.pack(fill="x")
        self.story = tk.Label(right, bg=PANEL, fg=DIM, anchor="w", justify="left", wraplength=520)
        self.story.pack(fill="x", pady=(2, 10))
        self.rows = []
        for _ in range(3):
            f = tk.Frame(right, bg=PANEL)
            f.pack(fill="x", pady=8)
            lbl = tk.Label(f, bg=PANEL, fg=FG, anchor="w", font=("TkDefaultFont", 11, "bold"))
            lbl.pack(anchor="w")
            row2 = tk.Frame(f, bg=PANEL)
            row2.pack(fill="x", pady=(2, 0))
            bar = tk.Canvas(row2, width=220, height=10, bg=BG, highlightthickness=0)
            bar.pack(side="left")
            cnt = tk.Label(row2, bg=PANEL, fg=DIM, width=12, anchor="w")
            cnt.pack(side="left", padx=8)
            btn = button(row2, "Take me there", None, BG, OPEN)
            btn.pack(side="left")
            hint = tk.Label(f, bg=PANEL, fg=DIM, anchor="w", wraplength=520, justify="left")
            hint.pack(anchor="w")
            self.rows.append((lbl, bar, cnt, btn, hint))
        self.reward = tk.Label(right, bg=PANEL, fg=YEL, anchor="w", font=("TkDefaultFont", 10, "bold"))
        self.reward.pack(fill="x", pady=(12, 0))
        self.refresh()
        self.loop()

    def value(self, s):
        stat, target = s[1], s[2]
        v = len(self.prog.have) if stat == "trophies" else self.prog.stats[stat]
        if not (len(s) > 5 and s[5]):
            v -= (self.st.get("base") or {}).get(stat, 0)
        return max(0, min(v, target))

    def progress(self, s, m):
        if m["id"] in self.st["done"]:
            return s[2], s[2]
        if m["id"] != self.st["active"]:
            return 0, s[2]
        return self.value(s), s[2]

    def loop(self):
        m = MISSION_BY_ID.get(self.st["active"])
        if m and all(self.value(s) >= s[2] for s in m["steps"]):
            self.complete(m)
        if self.winfo_ismapped():
            self.refresh()
        self.after(1000, self.loop)

    def complete(self, m):
        self.st["done"].append(m["id"])
        self.prog.add("missions_done")
        lv = self.prog.gain(m["xp"], quiet=True)
        nxt = next((x for x in MISSIONS if x["id"] not in self.st["done"]), None)
        self.st["active"] = nxt["id"] if nxt else None
        self.st["base"] = dict(self.prog.stats) if nxt else None
        EXTRAS.save()
        msg = f"Mission complete: {m['name']}! You earned the {m['patch']} and {m['xp']} XP."
        msg += f" Next up: {nxt['name']}." if nxt else " That's ALL the missions. You're a Master of the Wire!"
        if lv:
            msg += f" LEVEL UP: {lv}!"
        self.mascot.say(msg, "happy", 10, prio=True)
        self.prog.party(80)
        self.view = nxt["id"] if nxt else m["id"]

    def announce(self):
        m = MISSION_BY_ID.get(self.st["active"])
        if m:
            self.mascot.say(f"{m['name']}: {m['story']} First step: {m['steps'][0][3]}", "happy", 12)

    def on_pick(self, _=None):
        sel = self.tree.selection()
        if not sel:
            return
        if sel[0] not in self.st["done"] and sel[0] != self.st["active"]:
            self.mascot.say("Finish the earlier missions first. No skipping ahead, clever fox!", "idle", 6)
            return
        self.view = sel[0]
        self.refresh()

    def refresh(self):
        for m in MISSIONS:
            state = ("done" if m["id"] in self.st["done"] else "active" if m["id"] == self.st["active"] else "locked")
            self.tree.item(m["id"], tags=(state,), values=(
                m["name"], {"done": "★ done", "active": "▶ active", "locked": "locked"}[state], f"+{m['xp']} XP"))
        self.count.configure(text=f"Patches: {len(self.st['done'])}/{len(MISSIONS)}")
        m = MISSION_BY_ID[self.view]
        self.title.configure(text=m["name"])
        self.story.configure(text=f"Rusty: {m['story']}")
        for (lbl, bar, cnt, btn, hint), s in zip(self.rows, m["steps"]):
            cur, target = self.progress(s, m)
            done = cur >= target
            lbl.configure(text=("★ " if done else "☆ ") + s[0], fg=ACCENT if done else FG)
            bar.delete("all")
            bar.create_rectangle(0, 0, 220 * cur / target, 10, fill=ACCENT if done else OPEN, outline="")
            cnt.configure(text=f"{cur:,}/{target:,}")
            btn.configure(command=lambda t=s[4]: self.go_tab(t))
            hint.configure(text="Hint: " + s[3])
        self.reward.configure(text=(f"Earned: {m['patch']} (+{m['xp']} XP)" if m["id"] in self.st["done"]
                                    else f"Reward: {m['patch']} and +{m['xp']} XP"))


# ---------------------------------------------------------------- put it all together
def go_tab(nb, name):
    for i in range(nb.index("end")):
        if nb.tab(i, "text").strip() == name:
            nb.select(i)
            return


def main():
    ps.Mascot, ps.TrafficTab = Mascot6, TrafficTab6  # v5's window now builds the upgraded pieces
    root = tk.Tk()
    app = ps.App(root)
    root.title("PortScope 6")
    prog, mascot, nb = app.prog, app.mascot, app.nb

    ble = BleTab(nb, mascot, prog)
    nb.insert(3, ble, text="  Bluetooth  ")
    missions = MissionsTab(nb, mascot, prog, lambda name: go_tab(nb, name))
    nb.add(missions, text="  Missions  ")
    nb.bind("<<NotebookTabChanged>>", lambda e: missions.announce() if nb.select() == str(missions) else None, add="+")

    orig_scan = app.scan_device

    def scan_device(ip):
        prog.add("map_scans")
        orig_scan(ip)

    app.devices.on_scan = scan_device

    # Rusty's wardrobe menu
    ward = EXTRAS.data["wardrobe"]
    for slot in WARDROBE:
        req = next((r for n, r, _ in WARDROBE[slot] if n == ward[slot]), None)
        if ward[slot] not in [n for n, _, _ in WARDROBE[slot]] or (req and not req(prog)):
            ward[slot] = WARDROBE[slot][0][0]
        mascot.outfit[slot] = ward[slot]
    mascot.set_level(prog.level())
    menubar = root.nametowidget(root.cget("menu"))
    wm = tk.Menu(menubar, tearoff=0, bg=PANEL, fg=FG, activebackground=ACCENT, activeforeground=DARK,
                 relief="flat", selectcolor=ACCENT)
    svars = {s: tk.StringVar(value=ward[s]) for s in WARDROBE}

    def wear(slot):
        ward[slot] = svars[slot].get()
        EXTRAS.save()
        mascot.wear(slot, ward[slot])
        prog.add("outfits")

    entries = []
    for slot, title in (("hat", "HAT"), ("face", "FACE"), ("neck", "NECK")):
        wm.add_command(label=title, state="disabled")
        for name, req, txt in WARDROBE[slot]:
            wm.add_radiobutton(label=name, variable=svars[slot], value=name, command=lambda s=slot: wear(s))
            entries.append((wm.index("end"), name, req, txt))

    def refresh_wardrobe():
        for idx, name, req, txt in entries:
            ok = req is None or req(prog)
            wm.entryconfig(idx, state="normal" if ok else "disabled", label=name if ok else f"{name}  (unlocks: {txt})")

    wm.configure(postcommand=refresh_wardrobe)
    menubar.insert_cascade(2, label="Wardrobe", menu=wm)

    for i in range(8):
        root.bind_all(f"<Control-Key-{i + 1}>", lambda e, i=i: nb.select(i))
    mascot.say("PortScope 6! New: Bluetooth, missions, replay, favorites and a wardrobe. Try the Missions tab!",
               "happy", 10)
    root.mainloop()


if __name__ == "__main__":
    main()

