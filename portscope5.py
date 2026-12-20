#!/usr/bin/env python3
"""PortScope 5: scanner + network map + packet capture (pcap, follow, record) + stats + quiz,
with Rusty the fox, XP levels, daily challenges, trophies and Nickthefox's graffiti tag.

Standard library only (needs python3-tk).   Run:  python3 portscope5.py
For packet capture:  sudo -E python3 portscope5.py
Only scan or watch networks you own or have permission to test.
"""
import csv
import errno
import ipaddress
import json
import math
import operator
import os
import queue
import random
import re
import socket
import struct
import threading
import time
import tkinter as tk
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from tkinter import filedialog, messagebox, ttk

BG, PANEL, FG, DIM = "#1b1d2a", "#262838", "#e8e8f0", "#8a8fa8"
ACCENT, STOP, OPEN, PINK, YEL, PURP = "#50fa7b", "#ff5555", "#8be9fd", "#ff79c6", "#f1fa8c", "#bd93f9"
DARK, TAG_ORANGE = "#10121a", "#ff7a00"
TIMEOUT, WORKERS, MAX_ROWS = 0.6, 256, 5000
ROLL_PACKETS, ROLL_KEEP = 5000, 10  # recording: packets per file, files to keep

PRESETS = {
    "Quick (top 20)": [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
                       993, 995, 1723, 3306, 3389, 5900, 8080, 8443],
    "Common (1-1024)": list(range(1, 1025)),
    "Wide (1-10000)": list(range(1, 10001)),
    "All (1-65535)": list(range(1, 65536)),
}
KIND_COLOR = {"Web": OPEN, "DNS": ACCENT, "TCP": "#7aa2f7", "UDP": YEL,
              "ICMP": PINK, "ARP": PURP, "Other": DIM}
EXPLAIN = {
    "Web": "Web traffic: pages and apps. Port 443 is the locked (encrypted) door, port 80 is unlocked.",
    "DNS": "DNS is the internet's phone book. It turns names like example.com into number addresses.",
    "TCP": "TCP is careful delivery: both sides confirm every message. It starts with a SYN, SYN-ACK, ACK handshake.",
    "UDP": "UDP is fast delivery with no confirmations. Great for video calls and games.",
    "ICMP": "ICMP is the 'ping' family. Computers knocking to ask: are you there?",
    "ARP": "ARP is devices on your network asking: who owns this address? Then the owner answers.",
    "Other": "A less common kind of packet. Even pros look these up!",
}
PORT_INFO = {
    21: "FTP: an old way to transfer files (not encrypted).",
    22: "SSH: a secure way to log in to another computer remotely.",
    23: "Telnet: old remote login with no encryption. Best turned off!",
    25: "SMTP: computers use this door to send email.",
    53: "DNS: the internet's phone book.",
    80: "HTTP: websites, the unlocked version.",
    110: "POP3: an old way to fetch email.",
    139: "NetBIOS: Windows file sharing on older networks.",
    143: "IMAP: reading email stored on a server.",
    443: "HTTPS: websites with a lock (encrypted).",
    445: "SMB: Windows file and printer sharing.",
    3306: "MySQL: a database server.",
    3389: "RDP: remote desktop for Windows.",
    5900: "VNC: sharing a computer's screen.",
    8080: "Alternate web port, often used by dev servers and gadgets.",
}
TIPS = [
    "Ports are like numbered doors on a computer. Each door leads to a different service!",
    "Ports 80 and 443 are the doors websites use. 443 is the locked, encrypted one.",
    "An open port isn't bad by itself. It just means a program is listening behind that door.",
    "TCP says 'knock knock' (SYN), 'who's there?' (SYN-ACK), 'me!' (ACK). That's the handshake.",
    "Only scan networks you own or have permission to test. Good hackers always ask first!",
    "A .pcap file is a recording of network traffic. Wireshark, tcpdump and PortScope can all read them!",
    "Try the filter: tcp and port==443. That's real Wireshark language!",
    "TTL means time to live. Every router subtracts one, so packets can't wander forever.",
    "Right-click a packet in Watch traffic for one-click filters and 'Follow conversation'.",
    "Most traffic is encrypted now, so you can see who talks to whom, but not what they say.",
]
JOKES = [
    "Why did the packet go to therapy? Too many unresolved headers.",
    "I'd tell you a UDP joke, but you might not get it.",
    "There's no place like 127.0.0.1.",
    "TCP jokes always land, because somebody confirms every one.",
    "A SYN packet walks into a bar. SYN-ACK says: I heard you. ACK says: great, now we're friends.",
    "Why do foxes love networking? We're great at sniffing... packets, obviously.",
    "My favorite port is 443. Secure, mysterious, and always encrypted.",
    "I don't always scan ports. But when I do, I ask permission first.",
    "Ping me later! I'll reply in under 20 milliseconds.",
    "Fox fact: I have never met a firewall I didn't want to politely knock on.",
    "Why was the router so calm? It always knows where to go.",
    "Foxes have amazing hearing. Wireshark is like giving your computer fox ears!",
]
TAG_LINES = [
    "Nickthefox was here!", "Fresh paint! Don't touch... oops.", "Nice tag! Nick owns this wall.",
    "Spray and scan! That's the Nickthefox way.", "Drip drip! The best signatures never dry.",
]
SAY = {
    "scan": ["Sniff sniff... checking every door for you!", "Time to politely rattle some doorknobs.",
             "Fox on the prowl! Nobody panic.", "Knock knock! Who's there? A very curious fox."],
    "open": ["Found an open door! Port {p} ({svc})", "Ooh, port {p} ({svc}) is open. Come on in!",
             "Port {p} ({svc}) is wide open, like a fox den at dinner time.",
             "Door found: port {p} ({svc}). Somebody's home!"],
    "none": ["Every door was closed. That's actually good for security!",
             "Nothing open. Either very secure or very shy.", "All doors locked. Somebody did their homework!"],
    "done": ["All done! {n} open door(s). Click a row and I'll explain it.",
             "Scan complete: {n} open door(s). I earned a snack.",
             "{n} open door(s) found. Click one and I'll tell you what lives there."],
    "devs": ["Found {n} device(s) at home on this network!", "{n} device(s) said hello. Friendly neighborhood!",
             "Spotted {n} device(s). That's a cozy little network."],
    "nodevs": ["No answers. Is that the right network range?", "Nobody home... or they're all hiding from a fox."],
    "levelup": ["LEVEL UP! You're level {lv}: {title}! Yip yip!",
                "Level {lv}: {title}! I'd high-five you but I live in a window.",
                "Ding! Level {lv}: {title}. You're on fire (the good kind)."],
    "right": ["Yip yip! Correct!", "Nailed it!", "Correct! Somebody's been studying."],
    "wrong": ["Not quite, but now you know!", "Oof, so close. Even foxes get it wrong!",
              "Nope! But mistakes are just packets that need resending."],
    "wake": ["Huh? I wasn't sleeping! I was... buffering.", "Five more minutes... oh! You're back!",
             "*yawn* Did I miss any packets?"],
    "badfilter": ["Hmm, I don't speak that filter yet. Try: dns, or tcp and port==443.",
                  "That filter confuses me. Check the cheat sheet in the Help menu!"],
    "watch": ["Ears up! Every dot is a packet: a tiny envelope of data.", "Listening... I can hear the packets whisper.",
              "Watching the wire! It's like bird watching, but for data."],
    "busy": ["Whoa, busy highway! Lots of packets zooming by.", "Rush hour on the wire! Everybody's sending something."],
    "saved": ["Saved as .pcap! You can open it in Wireshark too.", "Capture saved! Future you will thank present you."],
    "converted": ["Converted! Spreadsheets and scripts love CSV and JSON.", "Shape-shifted! Same packets, new outfit."],
    "opened": ["Opened a capture file! It's a recording of traffic. Click any packet to take it apart.",
               "Time travel! These packets happened before. Click one to investigate."],
    "rec": ["Recording! Like a security camera, but for packets.",
            "Rolling tape! I only keep the newest files so your disk stays happy."],
    "tls": ["Encrypted! That gibberish is on purpose. Only the two ends hold the key.",
            "All scrambled. TLS is doing its job!"],
    "plain": ["Plain text! Anyone on the wire could read that. This is why we love HTTPS.",
              "Readable! Spooky. Never send secrets like this."],
    "tap": TAG_LINES,
}
ACC_LINES = {2: "I earned a scarf! Looking sharp.", 5: "Headphones unlocked! Now I hear packets in stereo.",
             8: "A crown! All hail the Packet Fox.", 12: "Sparkles! I'm basically a legend now."}


def line(key, **kw):
    return random.choice(SAY[key]).format(**kw)


EXAMPLE_FILTERS = ["dns", "tcp and port==443", "udp or icmp", "not arp", "ip.addr==192.168.1.1",
                   "len>1000", "port==53"]
OPEN_TYPES = [("Capture files", "*.pcap *.pcapng *.cap"), ("All files", "*.*")]
SAVE_TYPES = [("Capture file (.pcap)", "*.pcap"), ("Spreadsheet (.csv)", "*.csv"),
              ("JSON (.json)", "*.json"), ("Text report (.txt)", "*.txt")]
FLAGS = ((0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"), (0x04, "RST"), (0x08, "PSH"))
FLAG_HELP = {"SYN": "knock knock: start a conversation", "ACK": "got it!", "FIN": "goodbye: end politely",
             "RST": "slam the door: reset the connection", "PSH": "deliver this right now"}
IP_NAMES = {1: "ICMP (ping)", 6: "TCP", 17: "UDP", 58: "ICMPv6"}
ICMP_INFO = {8: "Ping! Are you there?", 0: "Ping reply: I'm here!", 128: "Ping! Are you there?",
             129: "Ping reply: I'm here!", 135: "Who has this address? (IPv6 version of ARP)",
             136: "I'm here! (IPv6 answer to that question)"}

QUIZ = [
    ("Which port do secure websites (HTTPS) use?", ["80", "443", "22", "25"], 1,
     "Port 443 is the locked door for encrypted websites."),
    ("What does DNS do?", ["Speeds up Wi-Fi", "Turns names into number addresses", "Blocks viruses",
                           "Stores your files"], 1, "DNS is the internet's phone book."),
    ("What is an IP address?", ["A house number for the internet", "A kind of virus", "A web browser",
                                "A password"], 0, "Every device on a network gets one so others can find it."),
    ("Which protocol is the 'ping' family?", ["ICMP", "ARP", "DNS", "SMB"], 0,
     "ICMP is how computers ask: are you there?"),
    ("A TCP handshake begins with which flag?", ["ACK", "SYN", "FIN", "RST"], 1,
     "SYN is the 'knock knock' that starts the conversation."),
    ("Which is fast but doesn't confirm delivery?", ["TCP", "UDP", "HTTPS", "SSH"], 1,
     "UDP skips the confirmations, which is great for video calls and games."),
    ("What does an open port mean?", ["The computer is broken", "A program is listening behind that door",
                                      "You've been hacked", "The Wi-Fi is off"], 1,
     "Open just means something is listening. It's not bad by itself!"),
    ("Which port is SSH (secure remote login)?", ["22", "23", "80", "3306"], 0,
     "Port 22 is SSH. Port 23 is Telnet, its old and unencrypted cousin."),
    ("Who should you ask before scanning a network?", ["Nobody", "The network's owner", "Your pet fox",
                                                       "Your browser"], 1, "Always get permission first. That's the golden rule!"),
    ("What is ARP asking?", ["Who owns this address?", "What time is it?", "Is the website down?",
                             "Can I have a password?"], 0, "ARP helps devices on your network find each other."),
    ("What is a .pcap file?", ["A recording of network packets", "A picture format", "A game save",
                               "A password list"], 0, "Wireshark, tcpdump and PortScope can all open them."),
    ("What does the filter 'tcp and port==443' show?", ["Only TCP packets using port 443",
                                                         "Everything except TCP", "All DNS packets",
                                                         "Only your own packets"], 0,
     "'and' means both parts must match."),
    ("What is TTL?", ["How many hops a packet has left", "A type of cable", "A web address",
                      "The packet's size"], 0, "Each router subtracts one, so lost packets don't wander forever."),
    ("What does a TCP RST flag mean?", ["Slam the door: reset the connection", "Resend the file",
                                        "Rest for a while", "Request a secret"], 0,
     "RST ends a connection abruptly, like slamming a door."),
    ("What does 'Follow conversation' show?", ["Both sides of a TCP chat, in order", "Your browser history",
                                               "A list of open ports", "Your Wi-Fi password"], 0,
     "It stitches the packets of one conversation back together."),
    ("Why can't you read HTTPS packet contents?", ["They're encrypted", "They're too small",
                                                   "They're deleted", "They're in another language"], 0,
     "TLS scrambles the data so only the two ends can read it."),
]

# (key, name, description, tier, stat, target[, hidden])
BADGES = [
    ("knock", "Door Knocker", "Finish 10 port scans", "bronze", "scans", 10),
    ("locksmith", "Locksmith", "Finish 50 port scans", "silver", "scans", 50),
    ("opener", "Door Opener", "Find 25 open ports in total", "bronze", "opens", 25),
    ("masterkey", "Master Key", "Find 250 open ports in total", "silver", "opens", 250),
    ("polite", "Polite Explorer", "Scan the practice server, scanme.nmap.org", "bronze", "practice", 1),
    ("marathon", "Marathon Fox", "Finish a scan of 10,000+ doors", "silver", "big_scans", 1),
    ("everydoor", "Every Last Door", "Finish a scan of all 65,535 ports", "gold", "full_scans", 1),
    ("hood", "Neighborhood Watch", "Find 10 devices in total", "bronze", "devices", 10),
    ("crier", "Town Crier", "Find 50 devices in total", "silver", "devices", 50),
    ("spotter", "Packet Spotter", "Watch 1,000 packets", "bronze", "packets", 1000),
    ("hoarder", "Packet Hoarder", "Watch 25,000 packets", "silver", "packets", 25000),
    ("dragon", "Data Dragon", "Watch 250,000 packets", "gold", "packets", 250000),
    ("detective", "DNS Detective", "Spot 50 DNS lookups", "bronze", "dns", 50),
    ("pingpong", "Ping Pong", "See 20 ping packets", "bronze", "icmp", 20),
    ("variety", "Variety Pack", "See 5 different packet types", "silver", "kinds", 5),
    ("zoo", "Full Zoo", "See all 7 packet types", "gold", "kinds", 7),
    ("rush", "Rush Hour", "Catch 200 packets in a single second", "silver", "peak_pps", 200),
    ("night", "Night Watch", "Watch traffic for 30 minutes in total", "silver", "watch_secs", 1800),
    ("archivist", "Archivist", "Save 5 capture files", "bronze", "pcap_saves", 5),
    ("evidence", "Evidence Reader", "Open 5 capture files", "silver", "pcap_opens", 5),
    ("shifter", "Format Shifter", "Convert or export 5 files", "silver", "exports", 5),
    ("wizard", "Filter Wizard", "Use 25 different filters", "silver", "filters", 25),
    ("surgeon", "Packet Surgeon", "Take apart 150 different packets", "silver", "inspects", 150),
    ("statdet", "Data Detective", "View capture stats 15 times", "bronze", "stats_views", 15),
    ("stream", "Stream Reader", "Follow 5 conversations", "bronze", "follows", 5),
    ("collector", "Story Collector", "Follow 25 conversations", "silver", "follows", 25),
    ("tape", "Tape Recorder", "Record 3 sessions to disk", "bronze", "recordings", 3),
    ("blackbox", "Black Box", "Record 20,000 packets to disk", "silver", "recorded", 20000),
    ("study", "Study Buddy", "Finish 10 quizzes", "bronze", "quizzes", 10),
    ("whiz", "Quiz Whiz", "Get 5 out of 5 three times", "silver", "perfect", 3),
    ("grind", "Daily Grind", "Finish 10 daily challenges", "silver", "dailies", 10),
    ("streak7", "Fox Streak", "Keep a 7-day challenge streak", "silver", "streak", 7),
    ("triple", "Triple Crown", "Clear all 3 daily challenges on 5 different days", "gold", "perfect_days", 5),
    ("rising", "Rising Star", "Reach level 5", "bronze", "level", 5),
    ("cunning", "Cunning Fox", "Reach level 10", "silver", "level", 10),
    ("legend", "Legendary Fox", "Reach level 15", "gold", "level", 15),
    ("artist", "Street Artist", "Tap Nickthefox's graffiti tag 10 times", "silver", "tags", 10, True),
    ("wakeup", "Wake-Up Call", "Wake Rusty from a nap 5 times", "bronze", "wakes", 5, True),
]
BY_STAT = {}
for _b in BADGES:
    BY_STAT.setdefault(_b[4], []).append(_b)
TIER_XP = {"bronze": 50, "silver": 150, "gold": 400}
TIER_RANK = {"bronze": 0, "silver": 1, "gold": 2}
DAILY = [  # (id, text, stat, target, xp)
    ("scan3", "Finish 3 port scans", "scans", 3, 40),
    ("open5", "Find 5 open ports", "opens", 5, 40),
    ("dev1", "Find a device on your network", "devices", 1, 30),
    ("pk500", "Watch 500 packets", "packets", 500, 50),
    ("dns5", "Spot 5 DNS lookups", "dns", 5, 40),
    ("insp10", "Take apart 10 packets", "inspects", 10, 40),
    ("filt2", "Use 2 different filters", "filters", 2, 40),
    ("save1", "Save a capture file", "pcap_saves", 1, 40),
    ("open1", "Open a capture file", "pcap_opens", 1, 30),
    ("quiz1", "Finish a quiz", "quizzes", 1, 30),
    ("follow1", "Follow a conversation", "follows", 1, 40),
    ("rec1", "Record packets to disk", "recordings", 1, 40),
]
DAILY_BY_ID = {d[0]: d for d in DAILY}
TITLES = ["Kit", "Curious Kit", "Packet Pup", "Port Prowler", "Sniff Scout", "Net Tracker",
          "Wire Whisperer", "Header Hunter", "Subnet Sage", "Cunning Fox", "Shark Chaser",
          "Protocol Pro", "Packet Master", "Network Ninja", "Legendary Fox"]


def threshold(level):
    return 50 * (level - 1) * level


def level_of(xp):
    level = 1
    while xp >= threshold(level + 1):
        level += 1
    return level


def level_title(level):
    return TITLES[min(level, len(TITLES)) - 1]


def today():
    return time.strftime("%Y-%m-%d")


def yesterday():
    return time.strftime("%Y-%m-%d", time.localtime(time.time() - 86400))


# ---------------------------------------------------------------- helpers
def mix(a, b, t):
    ca = [int(a[i:i + 2], 16) for i in (1, 3, 5)]
    cb = [int(b[i:i + 2], 16) for i in (1, 3, 5)]
    return "#%02x%02x%02x" % tuple(int(x + (y - x) * t) for x, y in zip(ca, cb))


def mac(b):
    return ":".join(f"{x:02x}" for x in b)


def own(path):
    """When run with sudo, hand new files back to the real user."""
    try:
        if os.geteuid() == 0 and os.environ.get("SUDO_UID"):
            uid = int(os.environ["SUDO_UID"])
            os.chown(path, uid, int(os.environ.get("SUDO_GID", uid)))
    except (OSError, ValueError, AttributeError):
        pass


def ifaces():
    try:
        return ["All interfaces"] + [n for _, n in socket.if_nameindex()]
    except (AttributeError, OSError):
        return ["All interfaces"]


def parse_ports(text):
    text = text.strip()
    if text in PRESETS:
        return PRESETS[text]
    ports = set()
    try:
        for part in text.replace(" ", "").split(","):
            if not part:
                continue
            if "-" in part:
                a, b = part.split("-", 1)
                ports.update(range(int(a), int(b) + 1))
            else:
                ports.add(int(part))
    except ValueError:
        raise ValueError("Ports look like: 80,443,8000-8100 (or pick a preset).")
    if not ports or min(ports) < 1 or max(ports) > 65535:
        raise ValueError("Ports must be between 1 and 65535.")
    return sorted(ports)


def parse_targets(text):
    text = text.strip()
    if not text:
        raise ValueError("Enter a target, like 192.168.1.1 or scanme.nmap.org")
    try:
        net = ipaddress.ip_network(text, strict=False)
        if net.version != 4:
            raise ValueError("Only IPv4 is supported.")
        if net.num_addresses > 256:
            raise ValueError("Network too big. Use /24 or smaller.")
        return [str(h) for h in (net.hosts() if net.num_addresses > 2 else net)]
    except ValueError as e:
        if "supported" in str(e) or "too big" in str(e):
            raise
    try:
        return [socket.gethostbyname(text)]
    except OSError:
        raise ValueError(f"Couldn't find the host '{text}'.")


def local_subnet():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))  # no packet is actually sent
        ip = s.getsockname()[0]
        s.close()
        return ip, ".".join(ip.split(".")[:3]) + ".0/24"
    except OSError:
        return None, None


def service_name(port):
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def where(ip):
    try:
        return "home network" if ipaddress.ip_address(ip).is_private else "internet"
    except ValueError:
        return ""


def guess_device(ports):
    s = set(ports)
    if 62078 in s:
        return "Apple phone or tablet (probably)"
    if s & {445, 139}:
        return "Windows PC or file share"
    if 22 in s:
        return "Linux/Mac computer or server"
    if 53 in s:
        return "Router or DNS server"
    if s & {80, 443, 8080}:
        return "Router, camera or web gadget"
    return "Something quiet (maybe firewalled)"


def guess_icon(guess):
    for key, icon, col in (("Router", "R", YEL), ("Apple", "Ph", PINK), ("Windows", "PC", OPEN),
                           ("Linux", "PC", ACCENT), ("gadget", "IoT", PURP)):
        if key in guess:
            return icon, col
    return "?", DIM


class Tip:
    def __init__(self, widget, text):
        self.w, self.text, self.tw = widget, text, None
        widget.bind("<Enter>", self.show, add="+")
        widget.bind("<Leave>", self.hide, add="+")
        widget.bind("<ButtonPress>", self.hide, add="+")

    def show(self, _=None):
        if self.tw:
            return
        self.tw = tk.Toplevel(self.w)
        self.tw.wm_overrideredirect(True)
        self.tw.wm_geometry(f"+{self.w.winfo_rootx() + 8}+{self.w.winfo_rooty() + self.w.winfo_height() + 6}")
        tk.Label(self.tw, text=self.text, bg=YEL, fg=DARK, padx=8, pady=4,
                 font=("TkDefaultFont", 9)).pack()

    def hide(self, _=None):
        if self.tw:
            self.tw.destroy()
            self.tw = None


def button(parent, text, cmd, bg=ACCENT, fg=DARK, tip=None):
    b = tk.Button(parent, text=text, command=cmd, bg=bg, fg=fg, activebackground=bg, activeforeground=fg,
                  relief="flat", cursor="hand2", padx=14, pady=4, font=("TkDefaultFont", 10, "bold"))
    b.base = bg
    b.bind("<Enter>", lambda e: b.configure(bg=mix(b.base, "#ffffff", 0.18)), add="+")
    b.bind("<Leave>", lambda e: b.configure(bg=b.base), add="+")
    if tip:
        Tip(b, tip)
    return b


def recolor(b, text=None, bg=None, fg=None):
    if text is not None:
        b.configure(text=text)
    if bg is not None:
        b.base = bg
        b.configure(bg=bg, activebackground=bg)
    if fg is not None:
        b.configure(fg=fg, activeforeground=fg)


def check(parent, text, var, cmd=None):
    return tk.Checkbutton(parent, text=text, variable=var, command=cmd, bg=BG, fg=FG, selectcolor=PANEL,
                          activebackground=BG, activeforeground=FG, highlightthickness=0)


def make_tree(parent, cols, **pack):
    kw = {"fill": "both", "expand": True}
    kw.update(pack)
    f = tk.Frame(parent, bg=BG)
    f.pack(**kw)
    tree = ttk.Treeview(f, columns=[c[0] for c in cols], show="headings", selectmode="browse")
    for cid, head, w in cols:
        tree.heading(cid, text=head)
        tree.column(cid, width=w, anchor="w")
    sb = ttk.Scrollbar(f, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=sb.set)
    tree.pack(side="left", fill="both", expand=True)
    sb.pack(side="right", fill="y")
    return tree


def setup_style(root):
    s = ttk.Style(root)
    s.theme_use("clam")
    s.configure("TEntry", fieldbackground=PANEL, foreground=FG, insertcolor=FG,
                bordercolor=PANEL, lightcolor=PANEL, darkcolor=PANEL)
    s.configure("TCombobox", fieldbackground=PANEL, background=PANEL, foreground=FG,
                arrowcolor=FG, bordercolor=PANEL, lightcolor=PANEL, darkcolor=PANEL)
    s.map("TCombobox", fieldbackground=[("readonly", PANEL)], foreground=[("readonly", FG)])
    root.option_add("*TCombobox*Listbox.background", PANEL)
    root.option_add("*TCombobox*Listbox.foreground", FG)
    s.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=OPEN,
                rowheight=24, borderwidth=0)
    s.configure("Treeview.Heading", background=BG, foreground=DIM, relief="flat",
                font=("TkDefaultFont", 10, "bold"))
    s.map("Treeview", background=[("selected", "#44475a")])
    s.configure("Scan.Horizontal.TProgressbar", troughcolor=PANEL, background=ACCENT,
                bordercolor=BG, lightcolor=ACCENT, darkcolor=ACCENT)
    s.configure("Vertical.TScrollbar", background=PANEL, troughcolor=BG, bordercolor=BG, arrowcolor=DIM)
    s.configure("TNotebook", background=BG, borderwidth=0)
    s.configure("TNotebook.Tab", background=PANEL, foreground=DIM, padding=(14, 8), borderwidth=0)
    s.map("TNotebook.Tab", background=[("selected", "#34374b")], foreground=[("selected", ACCENT)])


# ---------------------------------------------------------------- packets, filters, pcap files
def dns_info(payload):
    try:
        qr, i, parts = payload[2] & 0x80, 12, []
        while payload[i]:
            n = payload[i]
            parts.append(payload[i + 1:i + 1 + n].decode())
            i += n + 1
        if parts:
            return ("Answer for " if qr else "Asking for ") + ".".join(parts)
    except (IndexError, UnicodeDecodeError):
        pass
    return ""


def classify(proto, d, off, src, dst):
    p = {"src": src, "dst": dst, "size": len(d), "sport": None, "dport": None}
    if proto in (6, 17) and len(d) >= off + 8:
        sp, dp = struct.unpack("!HH", d[off:off + 4])
        p["sport"], p["dport"] = sp, dp
        if proto == 6:
            fl = d[off + 13] if len(d) > off + 13 else 0
            names = "+".join(n for b, n in FLAGS if fl & b) or "data"
            p["kind"] = "Web" if {80, 443} & {sp, dp} else "TCP"
            p["info"] = f"port {sp} to {dp} [{names}]"
        else:
            p["kind"] = "DNS" if 53 in (sp, dp) else "UDP"
            p["info"] = (dns_info(d[off + 8:]) if p["kind"] == "DNS" else "") or f"port {sp} to {dp}"
    elif proto in (1, 58) and len(d) > off:
        p["kind"], p["info"] = "ICMP", ICMP_INFO.get(d[off], f"ICMP type {d[off]}")
    else:
        p["kind"], p["info"] = "Other", f"protocol number {proto}"
    return p


def parse_packet(d):
    if len(d) < 14:
        return None
    et = struct.unpack("!H", d[12:14])[0]
    if et == 0x0806 and len(d) >= 42:
        op = struct.unpack("!H", d[20:22])[0]
        spa, tpa = socket.inet_ntoa(d[28:32]), socket.inet_ntoa(d[38:42])
        info = f"Who has {tpa}? Tell {spa}" if op == 1 else f"{spa} says: I'm here!"
        return {"kind": "ARP", "src": spa, "dst": tpa, "sport": None, "dport": None,
                "size": len(d), "info": info}
    if et == 0x0800 and len(d) >= 34:
        off = 14 + (d[14] & 15) * 4
        return classify(d[23], d, off, socket.inet_ntoa(d[26:30]), socket.inet_ntoa(d[30:34]))
    if et == 0x86DD and len(d) >= 54:
        return classify(d[20], d, 54, str(ipaddress.IPv6Address(d[22:38])),
                        str(ipaddress.IPv6Address(d[38:54])))
    return {"kind": "Other", "src": mac(d[6:12]), "dst": mac(d[0:6]), "sport": None, "dport": None,
            "size": len(d), "info": f"ethernet type 0x{et:04x}"}


OPS = {"==": operator.eq, "!=": operator.ne, ">": operator.gt, "<": operator.lt,
       ">=": operator.ge, "<=": operator.le}
FIELD_RE = re.compile(r"(ip\.addr|ip\.src|ip\.dst|port|tcp\.port|udp\.port|len)\s*(==|!=|>=|<=|>|<)\s*(\S+)", re.I)
WORDS = {"web", "dns", "tcp", "udp", "icmp", "arp", "other", "http", "https"}


def protos_of(p):
    k, s = p["kind"], {p["kind"].lower()}
    if k == "Web":
        s |= {"tcp", "http" if 80 in (p["sport"], p["dport"]) else "https"}
    elif k == "TCP":
        s.add("tcp")
    elif k in ("DNS", "UDP"):
        s.add("udp")
    return s


def make_term(t):
    t, neg = t.strip(), False
    while True:
        if t.lower().startswith("not "):
            neg, t = not neg, t[4:].strip()
        elif t.startswith("!") and not t.startswith("!="):
            neg, t = not neg, t[1:].strip()
        else:
            break
    if not t:
        raise ValueError("There's an empty piece in your filter.")
    m = FIELD_RE.fullmatch(t)
    if m:
        field, op, val = m.group(1).lower(), m.group(2), m.group(3)
        if field.startswith("ip."):
            if op not in ("==", "!="):
                raise ValueError("Addresses only work with == or !=")

            def f(p):
                a = {"ip.addr": (p["src"], p["dst"]), "ip.src": (p["src"],), "ip.dst": (p["dst"],)}[field]
                return (val in a) == (op == "==")
        else:
            try:
                n = int(val)
            except ValueError:
                raise ValueError(f"'{val}' should be a number.")
            if field == "len":
                def f(p):
                    return OPS[op](p["size"], n)
            else:
                if op not in ("==", "!="):
                    raise ValueError("Ports only work with == or !=")

                def f(p):
                    if field in ("tcp.port", "udp.port") and field[:3] not in protos_of(p):
                        return False
                    return (n in (p["sport"], p["dport"])) == (op == "==")
    elif t.lower() in WORDS:
        w = t.lower()

        def f(p):
            return w in protos_of(p)
    else:
        w = t.strip("\"'").lower()

        def f(p):
            return w in f"{p['src']} {p['dst']} {p['info']} {p['kind']}".lower()
    return (lambda p: not f(p)) if neg else f


def compile_filter(text):
    text = text.strip()
    if not text:
        return None
    groups = [[make_term(t) for t in re.split(r"\s+and\s+", g, flags=re.I)]
              for g in re.split(r"\s+or\s+", text, flags=re.I)]
    return lambda p: any(all(t(p) for t in g) for g in groups)


def decode_l4(proto, raw, off, L):
    payload, ports = b"", ()
    if proto == 6 and len(raw) >= off + 20:
        sp, dp, seq, ack = struct.unpack("!HHII", raw[off:off + 12])
        doff, fl = (raw[off + 12] >> 4) * 4, raw[off + 13]
        win = struct.unpack("!H", raw[off + 14:off + 16])[0]
        lines = [f"Source port: {sp}", f"Destination port: {dp} ({PORT_INFO.get(dp, service_name(dp))})",
                 f"Sequence number: {seq} (counts bytes so nothing gets lost)",
                 f"Acknowledgement: {ack}", f"Window: {win} (how much data the receiver can take)"]
        lines += [f"Flag {n}: {FLAG_HELP[n]}" for b, n in FLAGS if fl & b]
        L.append((f"TCP: port {sp} to {dp}", lines))
        payload, ports = raw[off + doff:], (sp, dp)
    elif proto == 17 and len(raw) >= off + 8:
        sp, dp, ln = struct.unpack("!HHH", raw[off:off + 6])
        L.append((f"UDP: port {sp} to {dp}", [f"Source port: {sp}",
                                              f"Destination port: {dp} ({PORT_INFO.get(dp, service_name(dp))})",
                                              f"Length: {ln} bytes"]))
        payload, ports = raw[off + 8:], (sp, dp)
        q = dns_info(payload) if 53 in ports else ""
        if q:
            L.append(("DNS: " + q, [q, "DNS turns names into number addresses."]))
    elif proto in (1, 58) and len(raw) > off + 1:
        L.append((f"ICMP: type {raw[off]}", [f"Type {raw[off]}, code {raw[off + 1]}",
                                             "ICMP carries little status messages, like ping."]))
        return
    else:
        return
    if payload:
        txt = "".join(chr(b) if 32 <= b < 127 else "." for b in payload[:64])
        note = ("Looks scrambled because it's encrypted (TLS). Only the two ends can read it!"
                if 443 in ports else "Readable bits show up as text; the rest becomes dots.")
        L.append((f"Data: {len(payload)} bytes", [f"Preview: {txt}", note]))


def decode_layers(raw):
    if len(raw) < 14:
        return [("Too short to decode", [])]
    et = struct.unpack("!H", raw[12:14])[0]
    ename = {0x800: "IPv4", 0x806: "ARP", 0x86DD: "IPv6"}.get(et, "other")
    L = [(f"Ethernet: {mac(raw[6:12])} to {mac(raw[0:6])}",
          [f"Destination MAC: {mac(raw[0:6])} (the next device's hardware address)",
           f"Source MAC: {mac(raw[6:12])}", f"Type: 0x{et:04x} ({ename})"])]
    if et == 0x0806 and len(raw) >= 42:
        op = struct.unpack("!H", raw[20:22])[0]
        L.append(("ARP: " + ("asking who owns an address" if op == 1 else "answering"),
                  [f"Operation: {op} ({'request' if op == 1 else 'reply'})",
                   f"Sender: {mac(raw[22:28])} / {socket.inet_ntoa(raw[28:32])}",
                   f"Target: {mac(raw[32:38])} / {socket.inet_ntoa(raw[38:42])}"]))
    elif et == 0x0800 and len(raw) >= 34:
        ihl, proto = (raw[14] & 15) * 4, raw[23]
        src, dst = socket.inet_ntoa(raw[26:30]), socket.inet_ntoa(raw[30:34])
        total = struct.unpack("!H", raw[16:18])[0]
        L.append((f"IPv4: {src} to {dst}",
                  [f"Header length: {ihl} bytes", f"Total length: {total} bytes",
                   f"Time to live: {raw[22]} (hops left before the packet gives up)",
                   f"Protocol: {proto} ({IP_NAMES.get(proto, 'other')})",
                   f"From: {src} ({where(src)})", f"To: {dst} ({where(dst)})"]))
        decode_l4(proto, raw, 14 + ihl, L)
    elif et == 0x86DD and len(raw) >= 54:
        src, dst = str(ipaddress.IPv6Address(raw[22:38])), str(ipaddress.IPv6Address(raw[38:54]))
        L.append((f"IPv6: {src} to {dst}",
                  [f"From: {src}", f"To: {dst}", f"Next header: {raw[20]} ({IP_NAMES.get(raw[20], 'other')})",
                   f"Hop limit: {raw[21]} (like TTL: hops left)"]))
        decode_l4(raw[20], raw, 54, L)
    return L


def hexdump(raw):
    note = "\n... (shortened)" if len(raw) > 4096 else ""
    raw = raw[:4096]
    out = []
    for i in range(0, len(raw), 16):
        chunk = raw[i:i + 16]
        hx = " ".join(f"{b:02x}" for b in chunk).ljust(47)
        out.append(f"{i:04x}  {hx}  " + "".join(chr(b) if 32 <= b < 127 else "." for b in chunk))
    return "\n".join(out) + note


def printable(data):
    return "".join(chr(b) if 32 <= b < 127 or b in (9, 10) else ("" if b == 13 else ".") for b in data)


def tcp_payload(raw):
    """For a TCP packet return (src, sport, dst, dport, seq, payload), else None."""
    if len(raw) < 14:
        return None
    et = struct.unpack("!H", raw[12:14])[0]
    if et == 0x0800 and len(raw) >= 34 and raw[23] == 6:
        off = 14 + (raw[14] & 15) * 4
        src, dst = socket.inet_ntoa(raw[26:30]), socket.inet_ntoa(raw[30:34])
        end = 14 + struct.unpack("!H", raw[16:18])[0]
    elif et == 0x86DD and len(raw) >= 54 and raw[20] == 6:
        off = 54
        src, dst = str(ipaddress.IPv6Address(raw[22:38])), str(ipaddress.IPv6Address(raw[38:54]))
        end = 54 + struct.unpack("!H", raw[18:20])[0]
    else:
        return None
    if len(raw) < off + 20:
        return None
    sp, dp, seq = struct.unpack("!HHI", raw[off:off + 8])
    return src, sp, dst, dp, seq, raw[off + (raw[off + 12] >> 4) * 4:end]


def to_ethernet(raw, link):
    if link == 1:
        return raw
    if link == 113 and len(raw) >= 16:  # Linux "cooked" capture (tcpdump -i any)
        return b"\0" * 12 + raw[14:16] + raw[16:]
    if link == 101 and raw:  # raw IP
        return b"\0" * 12 + (b"\x08\x00" if raw[0] >> 4 == 4 else b"\x86\xdd") + raw
    return None


def read_pcapng(data):
    end = ">" if data[8:12] == b"\x1a\x2b\x3c\x4d" else "<"
    pos, links, res, out = 0, [], [], []
    while pos + 12 <= len(data) and len(out) < Capture.MAX:
        btype, blen = struct.unpack(end + "II", data[pos:pos + 8])
        if blen < 12 or pos + blen > len(data):
            break
        body = data[pos + 8:pos + blen - 4]
        if btype == 1:  # interface description
            links.append(struct.unpack(end + "H", body[:2])[0])
            r, o = 1e-6, 8
            while o + 4 <= len(body):
                code, ln = struct.unpack(end + "HH", body[o:o + 4])
                if code == 0:
                    break
                if code == 9 and ln >= 1:
                    v = body[o + 4]
                    r = 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
                o += 4 + (ln + 3) // 4 * 4
            res.append(r)
        elif btype == 6 and len(body) >= 20:  # enhanced packet
            ifid, th, tl, cap = struct.unpack(end + "IIII", body[:16])
            eth = to_ethernet(body[20:20 + cap], links[ifid] if ifid < len(links) else 1)
            if eth:
                out.append((((th << 32) | tl) * (res[ifid] if ifid < len(res) else 1e-6), eth))
        pos += blen
    return out


def read_capture(path):
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        raise ValueError("That file is too small to be a capture.")
    magic = data[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        out = read_pcapng(data)
    else:
        kinds = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
                 b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}
        if magic not in kinds:
            raise ValueError("This doesn't look like a .pcap or .pcapng file.")
        end, res = kinds[magic]
        link = struct.unpack(end + "I", data[20:24])[0] & 0x0FFFFFFF
        pos, out = 24, []
        while pos + 16 <= len(data) and len(out) < Capture.MAX:
            sec, frac, incl, _ = struct.unpack(end + "IIII", data[pos:pos + 16])
            raw = data[pos + 16:pos + 16 + incl]
            pos += 16 + incl
            eth = to_ethernet(raw, link)
            if eth:
                out.append((sec + frac * res, eth))
    if not out:
        raise ValueError("No packets I understand in that file (unsupported link type?).")
    return out


def pcap_header():
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def pcap_record(ts, raw):
    sec = int(ts)
    return struct.pack("<IIII", sec, int((ts - sec) * 1e6), len(raw), len(raw)) + raw


def write_pcap(path, items):
    with open(path, "wb") as f:
        f.write(pcap_header())
        for ts, raw in items:
            f.write(pcap_record(ts, raw))
    own(path)


def save_items(path, items):
    """Write .csv/.json/.txt reports, or a classic .pcap for anything else. Returns the kind."""
    ext = os.path.splitext(path)[1].lower()
    if ext not in (".csv", ".json", ".txt"):
        write_pcap(path, [(ts, raw) for ts, raw, _ in items])
        return "pcap"
    t0 = items[0][0]
    rows = [{"no": p["no"], "time": round(ts - t0, 6), "source": p["src"], "destination": p["dst"],
             "protocol": p["kind"], "length": len(raw), "info": p["info"]} for ts, raw, p in items]
    with open(path, "w", newline="", encoding="utf-8") as f:
        if ext == ".csv":
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
        elif ext == ".json":
            json.dump(rows, f, indent=2)
        else:
            for r in rows:
                f.write(f"{r['no']:>6} {r['time']:>12.6f} {r['source']:<39} {r['destination']:<39} "
                        f"{r['protocol']:<6} {r['length']:>5}  {r['info']}\n")
    own(path)
    return "export"


class Capture:
    MAX = 20000

    def __init__(self):
        self.clear()

    def clear(self):
        self.pkts, self.by_no, self.n, self.t0 = [], {}, 0, None

    def add(self, ts, raw, pkt):
        self.n += 1
        pkt["no"] = self.n
        if self.t0 is None:
            self.t0 = ts
        item = (ts, raw, pkt)
        self.pkts.append(item)
        self.by_no[self.n] = item
        if len(self.pkts) > self.MAX + 1000:
            for _, _, p in self.pkts[:1000]:
                self.by_no.pop(p["no"], None)
            del self.pkts[:1000]
        return item


class RollingWriter:
    """Records packets to numbered .pcap files, keeping only the newest few."""

    def __init__(self, folder):
        self.folder, self.f, self.count, self.total, self.index, self.files = folder, None, 0, 0, 0, []
        self.stamp = time.strftime("%Y%m%d_%H%M%S")

    def open_next(self):
        self.index += 1
        path = os.path.join(self.folder, f"portscope_{self.stamp}_{self.index:03d}.pcap")
        self.f = open(path, "wb")
        self.f.write(pcap_header())
        own(path)
        self.files.append(path)
        self.count = 0
        while len(self.files) > ROLL_KEEP:
            try:
                os.remove(self.files.pop(0))
            except OSError:
                pass

    def write(self, ts, raw):
        if self.f is None or self.count >= ROLL_PACKETS:
            self.close()
            self.open_next()
        self.f.write(pcap_record(ts, raw))
        self.count += 1
        self.total += 1

    def close(self):
        if self.f:
            self.f.close()
            self.f = None


class Sniffer(threading.Thread):
    def __init__(self, out, iface=None):
        super().__init__(daemon=True)
        self.out, self.halt = out, threading.Event()
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
        if iface:
            self.sock.bind((iface, 0))
        self.sock.settimeout(0.5)

    def run(self):
        while not self.halt.is_set():
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            if addr[0] == "lo":  # loopback shows each packet twice; keep one copy
                if addr[2] != 4:
                    continue
                way = "local"
            else:
                way = "sent" if addr[2] == 4 else "got"
            pkt = parse_packet(data)
            if pkt and self.out.qsize() < 5000:
                self.out.put((time.time(), data, pkt, way))
        self.sock.close()


# ---------------------------------------------------------------- Rusty the fox
class Mascot:
    ORANGE, PINKY, GOLD = "#ff8a3d", "#ffb3c7", "#ffd24a"

    def __init__(self, parent):
        self.frame = tk.Frame(parent, bg=BG)
        c = self.c = tk.Canvas(self.frame, width=104, height=104, bg=BG, highlightthickness=0)
        c.pack(side="left")
        O = self.ORANGE
        self.tail = c.create_polygon(0, 0, 0, 0, 0, 0, 0, 0, fill=O, outline="")
        self.tip = c.create_oval(0, 0, 0, 0, fill="white", outline="")
        c.create_polygon(20, 34, 18, 6, 40, 26, fill=O, outline="")
        c.create_polygon(24, 31, 19, 14, 35, 27, fill=self.PINKY, outline="")
        self.ear_r = c.create_polygon(0, 0, 0, 0, 0, 0, fill=O, outline="")
        self.ear_r_in = c.create_polygon(0, 0, 0, 0, 0, 0, fill=self.PINKY, outline="")
        c.create_polygon(14, 50, 22, 28, 48, 34, 74, 28, 82, 50, 66, 76, 48, 82, 30, 76, fill=O, outline="")
        c.create_polygon(14, 50, 30, 60, 48, 64, 66, 60, 82, 50, 66, 76, 48, 82, 30, 76, fill="white", outline="")
        self.pup = []
        for ex in (34, 62):
            c.create_oval(ex - 7, 43, ex + 7, 57, fill="#fff6e0", outline=DARK)
            self.pup.append(c.create_oval(ex - 3, 46, ex + 3, 54, fill=DARK, outline=""))
        self.lids = [c.create_rectangle(ex - 8, 42, ex + 8, 58, fill=O, outline="", state="hidden")
                     for ex in (34, 62)]
        c.create_oval(43, 66, 53, 73, fill=DARK, outline="")
        c.create_arc(41, 66, 55, 80, start=200, extent=140, style="arc", outline=DARK, width=2)
        self.open_mouth = c.create_arc(42, 70, 54, 82, start=180, extent=180, style="chord",
                                       fill="#8b1e2d", outline=DARK, state="hidden")
        # accessories that appear as Rusty levels up
        self.scarf = c.create_polygon(30, 72, 66, 72, 58, 84, 48, 96, 38, 84, fill=STOP, outline=DARK, state="hidden")
        self.band = c.create_arc(11, 16, 85, 80, start=0, extent=180, style="arc", width=4,
                                 outline="#6272a4", state="hidden")
        self.cups = [c.create_oval(6, 44, 17, 60, fill="#6272a4", outline=DARK, state="hidden"),
                     c.create_oval(79, 44, 90, 60, fill="#6272a4", outline=DARK, state="hidden")]
        self.crown = c.create_polygon(38, 30, 38, 17, 43, 24, 48, 13, 53, 24, 58, 17, 58, 30,
                                      fill=self.GOLD, outline=DARK, state="hidden")
        self.stars = [c.create_polygon(0, 0, 0, 0, 0, 0, fill=YEL, outline="", state="hidden") for _ in range(2)]
        self.zs = [c.create_text(0, 0, text="z", fill=YEL, font=("TkDefaultFont", 9 + i * 3, "bold"),
                                 state="hidden") for i in range(3)]
        self.text = tk.StringVar(value="Hi! I'm Rusty the fox, your network buddy. Pick a tab and let's explore!")
        tk.Label(self.frame, textvariable=self.text, bg=PANEL, fg=FG, wraplength=500,
                 justify="left", anchor="w", padx=14, pady=10).pack(side="left", fill="x",
                                                                    expand=True, padx=(8, 0))
        self.mood = self.base_mood = "idle"
        self.hold = self.lock = 0.0
        self.off, self.level, self.on_wake = 0.0, 1, None
        now = time.time()
        self.last, self.next_tip, self.next_blink, self.blink_end = now, now + 14, now + 3, 0.0
        self.next_twitch, self.twitch_end = now + 4, 0.0
        self.tick()

    def set_level(self, lv):
        self.level = lv
        c = self.c
        c.itemconfig(self.scarf, state="normal" if lv >= 2 else "hidden")
        for it in [self.band] + self.cups:
            c.itemconfig(it, state="normal" if lv >= 5 else "hidden")
        c.itemconfig(self.crown, state="normal" if lv >= 8 else "hidden")

    def say(self, text, mood="happy", secs=6, prio=False):
        now = time.time()
        if now < self.lock and not prio:
            return
        if prio:
            self.lock = now + secs
        self.text.set(text)
        self.mood, self.hold, self.last = mood, now + secs, now
        self.next_tip = self.hold + 10

    def base(self, mood):
        self.base_mood, self.last = mood, time.time()
        if not self.hold:
            self.mood = mood

    def poke(self, _=None):
        self.last = time.time()
        if self.mood == "sleep":
            self.mood = self.base_mood
            self.say(line("wake"), "happy", 5)
            if self.on_wake:
                self.on_wake()

    def tick(self):
        now, c = time.time(), self.c
        if self.hold and now > self.hold:
            self.hold, self.mood = 0.0, self.base_mood
        if self.mood == "idle" and not self.hold and now - self.last > 75:
            self.mood = "sleep"
            self.text.set("Zzz... (Rusty is napping. Wiggle the mouse to wake him!)")
        if not self.hold and self.mood != "sleep" and now > self.next_tip:
            self.text.set(random.choice(TIPS + JOKES))
            self.next_tip = now + 16
        happy, asleep = self.mood == "happy", self.mood == "sleep"
        off = math.sin(now * (8 if happy else 1.2 if asleep else 2)) * (6 if happy else 1.5 if asleep else 2)
        if happy:
            off = -abs(off)
        c.move("all", 0, off - self.off)
        self.off = off
        dx = {"scan": math.sin(now * 4) * 3, "happy": 0, "sleep": 0}.get(self.mood, math.sin(now * 0.7) * 1.5)
        for p, ex in zip(self.pup, (34, 62)):
            c.coords(p, ex - 3 + dx, 46 + off, ex + 3 + dx, 54 + off)
        wag = math.sin(now * (14 if happy else 0.8 if asleep else 2.5)) * (10 if happy else 2 if asleep else 4)
        tx, ty = 90 + wag, 42 + off
        c.coords(self.tail, 60, 86 + off, 84, 76 + off, tx, ty, 100, 64 + off)
        c.coords(self.tip, tx - 7, ty - 6, tx + 7, ty + 8)
        if now > self.next_twitch:
            self.twitch_end, self.next_twitch = now + 0.3, now + random.uniform(3, 7)
        tdx = math.sin(now * 40) * 4 if now < self.twitch_end else 0
        c.coords(self.ear_r, 76, 34 + off, 78 + tdx, 6 + off, 56, 26 + off)
        c.coords(self.ear_r_in, 72, 31 + off, 77 + tdx, 14 + off, 61, 27 + off)
        if now > self.next_blink:
            self.blink_end, self.next_blink = now + 0.15, now + random.uniform(2.5, 5)
        for lid in self.lids:
            c.itemconfig(lid, state="normal" if asleep or now < self.blink_end else "hidden")
        c.itemconfig(self.open_mouth, state="normal" if happy else "hidden")
        for i, star in enumerate(self.stars):
            if self.level >= 12:
                a = now * 2 + i * math.pi
                x, y = 48 + 46 * math.cos(a), 34 + off + 12 * math.sin(a)
                c.coords(star, x, y - 5, x + 1.5, y - 1.5, x + 5, y, x + 1.5, y + 1.5,
                         x, y + 5, x - 1.5, y + 1.5, x - 5, y, x - 1.5, y - 1.5)
                c.itemconfig(star, state="normal")
            else:
                c.itemconfig(star, state="hidden")
        for i, z in enumerate(self.zs):
            if asleep:
                ph = (now * 0.6 + i / 3) % 1
                c.coords(z, 86 + ph * 10, 30 - ph * 24 + off)
                c.itemconfig(z, state="normal", fill=mix(YEL, BG, ph))
            else:
                c.itemconfig(z, state="hidden")
        c.after(40, self.tick)


# ---------------------------------------------------------------- Nickthefox's graffiti tag
class Graffiti:
    W, H = 330, 104

    def __init__(self, parent, on_tap):
        self.on_tap = on_tap
        c = self.c = tk.Canvas(parent, width=self.W, height=self.H, bg=BG, highlightthickness=0,
                               cursor="spraycan")
        c.pack(side="right", padx=(10, 0))
        rnd = random.Random(7)
        for r in range(7):  # brick wall
            for k in range(9):
                x = k * 40 - (20 if r % 2 else 0)
                c.create_rectangle(x, r * 16, x + 38, r * 16 + 14, outline="#262a3d", fill="#1f2233")
        for _ in range(55):  # spray speckles
            x, y, r = rnd.randint(10, 320), rnd.randint(8, 96), rnd.choice((1, 1, 2))
            c.create_oval(x - r, y - r, x + r, y + r, fill=rnd.choice((TAG_ORANGE, "black")), outline="")
        pts = (30, 86, 110, 76, 200, 84, 310, 68)  # swoosh underline
        c.create_line(*pts, smooth=True, width=9, fill="black", capstyle="round")
        c.create_line(*pts, smooth=True, width=4, fill=TAG_ORANGE, capstyle="round")
        font = ("TkDefaultFont", 31, "bold italic")
        for d in range(6, 0, -1):  # black 3D extrusion
            self.txt(168 + d, 40 + d, "black", font)
        for dx, dy in ((-3, 0), (3, 0), (0, -3), (0, 3), (-2, -2), (2, -2), (-2, 2), (2, 2)):
            self.txt(168 + dx, 40 + dy, "black", font)
        self.txt(168, 40, TAG_ORANGE, font)
        for sx, sy in ((304, 14), (22, 20), (314, 92)):  # sparkles
            c.create_polygon(sx, sy - 8, sx + 2, sy - 2, sx + 8, sy, sx + 2, sy + 2, sx, sy + 8,
                             sx - 2, sy + 2, sx - 8, sy, sx - 2, sy - 2, fill=TAG_ORANGE, outline="black")
        self.drips = []
        for x in (62, 104, 146, 196, 240, 282):
            items = (c.create_line(0, 0, 0, 0, width=8, fill="black", capstyle="round"),
                     c.create_line(0, 0, 0, 0, width=4, fill=TAG_ORANGE, capstyle="round"),
                     c.create_oval(0, 0, 0, 0, fill="black", outline=""),
                     c.create_oval(0, 0, 0, 0, fill=TAG_ORANGE, outline=""))
            self.drips.append({"x": x, "len": 0.0, "max": rnd.uniform(12, 34), "v": rnd.uniform(0.15, 0.5),
                               "wait": rnd.randint(0, 80), "items": items})
        self.sparks = []
        c.bind("<Button-1>", self.tap)
        self.tick()

    def txt(self, x, y, fill, font):
        try:
            self.c.create_text(x, y, text="Nickthefox", fill=fill, font=font, angle=4)
        except tk.TclError:
            self.c.create_text(x, y, text="Nickthefox", fill=fill, font=font)

    def tap(self, e):
        for _ in range(10):
            item = self.c.create_oval(e.x - 2, e.y - 2, e.x + 2, e.y + 2, outline="",
                                      fill=random.choice((TAG_ORANGE, "black")))
            self.sparks.append([item, random.uniform(-3, 3), random.uniform(-4, 0), 18])
        self.on_tap()

    def tick(self):
        c = self.c
        for d in self.drips:
            if d["wait"] > 0:
                d["wait"] -= 1
            else:
                d["len"] += d["v"]
                if d["len"] >= d["max"]:
                    d["wait"], d["len"], d["max"] = random.randint(60, 200), 0.0, random.uniform(12, 34)
            l1, l2, o1, o2 = d["items"]
            x, y0 = d["x"], 62
            y1 = y0 + d["len"]
            state = "normal" if d["len"] > 1 else "hidden"
            c.coords(l1, x, y0, x, y1)
            c.coords(l2, x, y0, x, y1)
            c.coords(o1, x - 5, y1 - 4, x + 5, y1 + 6)
            c.coords(o2, x - 3, y1 - 2, x + 3, y1 + 4)
            for it in d["items"]:
                c.itemconfig(it, state=state)
        for s in self.sparks[:]:
            c.move(s[0], s[1], s[2])
            s[2] += 0.4
            s[3] -= 1
            if s[3] <= 0:
                c.delete(s[0])
                self.sparks.remove(s)
        c.after(50, self.tick)


# ---------------------------------------------------------------- XP, levels, daily challenges
class Progress:
    FILE = os.path.expanduser("~/.portscope_save.json")
    CONFETTI = (ACCENT, YEL, PINK, OPEN, TAG_ORANGE, PURP)

    def __init__(self, parent, mascot, on_rewards):
        self.mascot, self.dirty = mascot, False
        self.xp, self.stats, self.have, self.kinds = 0, Counter(), set(), set()
        self.daily = {"date": "", "ids": [], "base": {}, "done": []}
        self.streak = {"count": 0, "last": ""}
        try:
            with open(self.FILE) as f:
                d = json.load(f)
            self.xp, self.stats = int(d.get("xp", 0)), Counter(d.get("stats", {}))
            self.have, self.kinds = set(d.get("badges", [])), set(d.get("kinds", []))
            if isinstance(d.get("daily"), dict) and all(k in d["daily"] for k in self.daily):
                self.daily = d["daily"]
            if isinstance(d.get("streak"), dict) and all(k in d["streak"] for k in self.streak):
                self.streak = d["streak"]
        except (OSError, ValueError, TypeError):
            pass
        if any(i not in DAILY_BY_ID for i in self.daily["ids"]):
            self.daily["date"] = ""
        self.stats["level"] = level_of(self.xp)
        mascot.set_level(self.level())
        mascot.on_wake = lambda: self.add("wakes")
        self.roll_daily()

        self.frame = tk.Frame(parent, bg=BG)
        self.strip = tk.Canvas(self.frame, height=38, bg=BG, highlightthickness=0)
        self.strip.pack(side="left", fill="x", expand=True)
        button(self.frame, "Rewards", on_rewards, PANEL, FG, tip="Daily challenges and trophies").pack(side="right")
        self.shown, self.floaters, self.confetti = 0.0, [], []
        self.tick()
        self.frame.after(4000, self.autosave)

    # ---- numbers
    def level(self):
        return level_of(self.xp)

    def streak_now(self):
        return self.streak["count"] if self.streak["last"] in (today(), yesterday()) else 0

    def daily_rows(self):
        out = []
        for i in self.daily["ids"]:
            _, text, stat, target, xp = DAILY_BY_ID[i]
            cur = max(0, self.stats[stat] - self.daily["base"].get(stat, 0))
            out.append((text, min(cur, target), target, xp, i in self.daily["done"]))
        return out

    def roll_daily(self):
        if self.daily.get("date") == today():
            return
        ids = random.Random(today()).sample([d[0] for d in DAILY], 3)
        self.daily = {"date": today(), "ids": ids, "done": [],
                      "base": {DAILY_BY_ID[i][2]: self.stats[DAILY_BY_ID[i][2]] for i in ids}}
        self.dirty = True

    # ---- earning
    def gain(self, xp, quiet=False):
        old = self.level()
        self.xp += xp
        self.dirty = True
        self.floaters.append([f"+{xp} XP", 32])
        new = self.level()
        if new > old:
            self.mascot.set_level(new)
            self.party(70)
            if not quiet:
                extra = " ".join(ACC_LINES[l] for l in range(old + 1, new + 1) if l in ACC_LINES)
                self.mascot.say((line("levelup", lv=new, title=level_title(new)) + " " + extra).strip(),
                                "happy", 9, prio=True)
            self.set_max("level", new)
            return new
        return None

    def add(self, stat, n=1):
        self.stats[stat] += n
        self.dirty = True
        self.check(stat)

    def set_max(self, stat, v):
        if v > self.stats[stat]:
            self.stats[stat] = v
            self.dirty = True
            self.check(stat)

    def add_kind(self, kind):
        if kind not in self.kinds:
            self.kinds.add(kind)
            self.set_max("kinds", len(self.kinds))

    def check(self, stat):
        v = self.stats[stat]
        for b in BY_STAT.get(stat, ()):
            if b[0] not in self.have and v >= b[5]:
                self.unlock(b)
        for i in list(self.daily["ids"]):
            _, text, s, target, xp = DAILY_BY_ID[i]
            if s == stat and i not in self.daily["done"] and v - self.daily["base"].get(s, 0) >= target:
                self.finish_daily(i, text, xp)

    def unlock(self, b):
        key, name, desc, tier = b[:4]
        if key in self.have:
            return
        self.have.add(key)
        xp, old = TIER_XP[tier], self.level()
        lv = self.gain(xp, quiet=True)
        msg = f"New {tier} badge: {name}! {desc}. +{xp} XP"
        if lv:
            extra = " ".join(ACC_LINES[l] for l in range(old + 1, lv + 1) if l in ACC_LINES)
            msg += f"  LEVEL UP: level {lv}, {level_title(lv)}! {extra}"
        self.mascot.say(msg.strip(), "happy", 9, prio=True)
        self.party(40)

    def finish_daily(self, i, text, xp):
        self.daily["done"].append(i)
        if self.streak["last"] != today():
            self.streak["count"] = self.streak["count"] + 1 if self.streak["last"] == yesterday() else 1
            self.streak["last"] = today()
            self.set_max("streak", self.streak["count"])
        bonus = min(self.streak["count"], 7) * 5
        self.add("dailies")
        msg = f"Daily challenge done: {text}! +{xp + bonus} XP (streak bonus {bonus})"
        if len(self.daily["done"]) == 3:
            xp += 50
            self.add("perfect_days")
            msg = "All three daily challenges cleared! Triple crown! +50 bonus XP"
        lv = self.gain(xp + bonus, quiet=True)
        self.mascot.say(msg + (f"  LEVEL UP: {lv}!" if lv else ""), "happy", 9, prio=True)
        self.party(50)
        self.dirty = True

    # ---- saving
    def save(self):
        try:
            with open(self.FILE, "w") as f:
                json.dump({"xp": self.xp, "stats": dict(self.stats), "badges": sorted(self.have),
                           "kinds": sorted(self.kinds), "daily": self.daily, "streak": self.streak}, f)
            own(self.FILE)
            self.dirty = False
        except OSError:
            pass

    def autosave(self):
        self.roll_daily()
        if self.dirty:
            self.save()
        self.frame.after(4000, self.autosave)

    # ---- the animated XP strip
    def party(self, n):
        w = max(self.strip.winfo_width(), 640)
        for _ in range(n):
            self.confetti.append([random.uniform(0, w), random.uniform(-20, 0), random.uniform(-1, 1),
                                  random.uniform(0.5, 2), random.choice(self.CONFETTI), random.randint(3, 6), 45])

    def tick(self):
        c = self.strip
        c.delete("all")
        w = max(c.winfo_width(), 640)
        lv = self.level()
        lo, hi = threshold(lv), threshold(lv + 1)
        goal = (self.xp - lo) / (hi - lo)
        self.shown = 0.0 if goal < self.shown - 0.5 else self.shown + (goal - self.shown) * 0.2
        bx, bw = 236, 250
        c.create_text(4, 19, anchor="w", text=f"Level {lv}: {level_title(lv)}", fill=YEL,
                      font=("TkDefaultFont", 10, "bold"))
        c.create_rectangle(bx, 12, bx + bw, 26, fill=PANEL, outline="")
        c.create_rectangle(bx, 12, bx + bw * self.shown, 26, fill=ACCENT, outline="")
        c.create_text(bx + bw + 10, 19, anchor="w", fill=DIM, text=f"{self.xp - lo:,}/{hi - lo:,} XP")
        s = self.streak_now()
        c.create_text(w - 6, 19, anchor="e", fill=YEL if s else DIM,
                      text=f"Streak: {s} day{'s' if s != 1 else ''}   ·   Trophies {len(self.have)}/{len(BADGES)}")
        for f in self.floaters[:]:
            f[1] -= 1
            c.create_text(bx + bw * self.shown, 4 + f[1] * 0.4, text=f[0], fill=mix(ACCENT, BG, 1 - f[1] / 32),
                          font=("TkDefaultFont", 9, "bold"))
            if f[1] <= 0:
                self.floaters.remove(f)
        for p in self.confetti[:]:
            p[0] += p[2]
            p[1] += p[3]
            p[3] += 0.15
            p[6] -= 1
            c.create_rectangle(p[0], p[1], p[0] + p[5], p[1] + p[5], fill=p[4], outline="")
            if p[6] <= 0 or p[1] > 40:
                self.confetti.remove(p)
        c.after(50, self.tick)


# ---------------------------------------------------------------- animations
class Radar:
    def __init__(self, parent, size=210):
        self.s = size
        self.c = tk.Canvas(parent, width=size, height=size, bg=PANEL, highlightthickness=0)
        self.angle, self.active, self.blips = 0.0, False, []
        self.tick()

    def ping(self, port):
        m = self.s / 2 - 8
        self.blips.append((random.uniform(0, 6.283), random.uniform(0.25, 0.9) * m, port, time.time()))
        self.blips = self.blips[-40:]

    def clear(self):
        self.blips = []

    def tick(self):
        c, m, now = self.c, self.s / 2, time.time()
        c.delete("all")
        for k in (1, 2, 3):
            r = m * k / 3 - 6
            c.create_oval(m - r, m - r, m + r, m + r, outline="#34374b")
        c.create_line(m, 6, m, self.s - 6, fill="#34374b")
        c.create_line(6, m, self.s - 6, m, fill="#34374b")
        R = m - 6
        if self.active:
            self.angle = (self.angle + 0.12) % 6.283
            for i in range(16):
                a = self.angle - i * 0.07
                c.create_line(m, m, m + R * math.cos(a), m + R * math.sin(a),
                              fill=mix(ACCENT, PANEL, i / 16), width=2)
        for a, r, port, born in self.blips:
            x, y, age = m + r * math.cos(a), m + r * math.sin(a), now - born
            if age < 1.5:
                rr = 4 + age * 18
                c.create_oval(x - rr, y - rr, x + rr, y + rr, outline=mix(ACCENT, PANEL, age / 1.5))
            c.create_oval(x - 3, y - 3, x + 3, y + 3, fill=ACCENT, outline="")
            c.create_text(x + 6, y - 7, text=str(port), anchor="w", fill=FG, font=("TkDefaultFont", 8))
        c.create_oval(m - 3, m - 3, m + 3, m + 3, fill=ACCENT, outline="")
        c.after(40, self.tick)


class Highway:
    def __init__(self, parent):
        self.c = tk.Canvas(parent, height=104, bg=PANEL, highlightthickness=0)
        self.parts, self.watching = [], False
        self.tick()

    def send(self, kind, direction):
        if len(self.parts) > 90:
            return
        out = direction == "sent" or (direction == "local" and random.random() < 0.5)
        w = max(self.c.winfo_width(), 400)
        self.parts.append([70 if out else w - 70, 12 + random.randint(0, 4) * 18,
                           (1 if out else -1) * random.uniform(3, 7),
                           KIND_COLOR.get(kind, DIM), random.choice((4, 5, 6))])

    def tick(self):
        c = self.c
        w = max(c.winfo_width(), 400)
        c.delete("all")
        c.create_rectangle(14, 24, 56, 60, outline=ACCENT, width=2)
        c.create_rectangle(8, 64, 62, 70, fill=ACCENT, outline="")
        c.create_text(35, 86, text="YOU", fill=FG, font=("TkDefaultFont", 9, "bold"))
        cx = w - 40
        for dx, dy, r in ((-14, 4, 11), (0, -4, 15), (14, 4, 11)):
            c.create_oval(cx + dx - r, 40 + dy - r, cx + dx + r, 40 + dy + r, outline=OPEN, width=2)
        c.create_text(cx, 86, text="INTERNET", fill=FG, font=("TkDefaultFont", 9, "bold"))
        for lane in range(5):
            c.create_line(70, 12 + lane * 18, w - 70, 12 + lane * 18, fill="#34374b", dash=(2, 8))
        if not self.watching:
            c.create_text(w / 2, 52, fill=DIM, text="Press 'Start watching' and packets will zoom across here!")
        for p in self.parts:
            p[0] += p[2]
            c.create_line(p[0] - p[2] * 5, p[1], p[0], p[1], fill=p[3])
            c.create_oval(p[0] - p[4], p[1] - p[4], p[0] + p[4], p[1] + p[4], fill=p[3], outline="")
        self.parts = [p for p in self.parts if 60 < p[0] < w - 60]
        c.after(33, self.tick)


class NetMap:
    W, H = 380, 360

    def __init__(self, parent, on_pick):
        self.on_pick = on_pick
        self.c = tk.Canvas(parent, width=self.W, height=self.H, bg=PANEL, highlightthickness=0)
        self.nodes, self.sel = [], None
        self.c.bind("<Button-1>", lambda e: self.click(e, False))
        self.c.bind("<Double-Button-1>", lambda e: self.click(e, True))
        self.tick()

    def reset(self):
        self.nodes, self.sel = [], None

    def add(self, ip, guess):
        idx = len(self.nodes)
        ring, pos = divmod(idx, 10)
        icon, col = guess_icon(guess)
        self.nodes.append({"ip": ip, "icon": icon, "color": col, "r": 70 + ring * 34,
                           "a": pos * 2 * math.pi / 10 + ring * 0.35, "ph": random.uniform(0, 6),
                           "tag": "." + ip.split(".")[-1] if "." in ip else ip, "x": 0, "y": 0})

    def click(self, e, go):
        best = min(self.nodes, key=lambda n: (n["x"] - e.x) ** 2 + (n["y"] - e.y) ** 2, default=None)
        if best and (best["x"] - e.x) ** 2 + (best["y"] - e.y) ** 2 < 24 ** 2:
            self.sel = best["ip"]
            self.on_pick(best["ip"], go)

    def tick(self):
        c, now = self.c, time.time()
        c.delete("all")
        cx, cy = self.W / 2, self.H / 2
        for r in (70, 104, 138, 172):
            c.create_oval(cx - r, cy - r, cx + r, cy + r, outline="#2f3247")
        if not self.nodes:
            c.create_text(cx, cy + 70, text="Press 'Find devices' and I'll draw your neighborhood!",
                          fill=DIM, width=260, justify="center")
        for n in self.nodes:
            x = cx + n["r"] * math.cos(n["a"])
            y = cy + n["r"] * math.sin(n["a"]) + math.sin(now * 2 + n["ph"]) * 3
            n["x"], n["y"] = x, y
            c.create_line(cx, cy, x, y, fill="#3a3e57", dash=(3, 5))
            p = (now * 0.5 + n["ph"]) % 1
            px, py = cx + (x - cx) * p, cy + (y - cy) * p
            c.create_oval(px - 3, py - 3, px + 3, py + 3, fill=n["color"], outline="")
            r = 15 if n["icon"] == "R" else 12
            if n["ip"] == self.sel:
                ph = (now * 14) % 10
                c.create_oval(x - r - 4 - ph, y - r - 4 - ph, x + r + 4 + ph, y + r + 4 + ph,
                              outline=mix(n["color"], PANEL, ph / 10))
            c.create_oval(x - r, y - r, x + r, y + r, fill=PANEL, outline=n["color"], width=2)
            c.create_text(x, y, text=n["icon"], fill=n["color"], font=("TkDefaultFont", 8, "bold"))
            c.create_text(x, y + r + 8, text=n["tag"], fill=FG, font=("TkDefaultFont", 8))
        c.create_oval(cx - 18, cy - 18, cx + 18, cy + 18, fill=ACCENT, outline="")
        c.create_text(cx, cy, text="YOU", fill=DARK, font=("TkDefaultFont", 9, "bold"))
        c.after(40, self.tick)


# ---------------------------------------------------------------- tabs
class ScanTab(tk.Frame):
    def __init__(self, parent, mascot, prog):
        super().__init__(parent, bg=BG)
        self.mascot, self.prog = mascot, prog
        self.q, self.stop, self.running = queue.Queue(), threading.Event(), False
        self.done = self.total = self.opens = self.nports = 0
        self.t0, self.t_text = 0.0, ""

        bar = tk.Frame(self, bg=BG)
        bar.pack(fill="x", pady=(12, 6))
        tk.Label(bar, text="Target", bg=BG, fg=DIM).grid(row=0, column=0, sticky="w")
        tk.Label(bar, text="Ports", bg=BG, fg=DIM).grid(row=0, column=1, sticky="w", padx=(12, 0))
        self.target = tk.StringVar(value="127.0.0.1")
        self.ports = tk.StringVar(value="Quick (top 20)")
        entry = ttk.Entry(bar, textvariable=self.target, width=26, font=("TkDefaultFont", 11))
        entry.grid(row=1, column=0, sticky="we", ipady=4)
        combo = ttk.Combobox(bar, textvariable=self.ports, values=list(PRESETS), width=20,
                             font=("TkDefaultFont", 11))
        combo.grid(row=1, column=1, padx=(12, 0), ipady=4)
        self.btn = button(bar, "Scan", self.toggle, tip="Knock on every door in the list")
        self.btn.grid(row=1, column=2, padx=(12, 0))
        bar.columnconfigure(0, weight=1)
        for w in (entry, combo):
            w.bind("<Return>", lambda e: self.toggle() if not self.running else None)

        quick = tk.Frame(self, bg=BG)
        quick.pack(fill="x", pady=(0, 4))
        tk.Label(quick, text="Quick start:", bg=BG, fg=DIM).pack(side="left")
        button(quick, "This computer", lambda: self.quick("127.0.0.1"), PANEL, FG,
               tip="Scan your own Linux system").pack(side="left", padx=6)
        button(quick, "Practice server", lambda: self.quick("scanme.nmap.org"), PANEL, FG,
               tip="scanme.nmap.org welcomes polite scans").pack(side="left")
        ip, _ = local_subnet()
        hint = "e.g. 192.168.1.1  ·  scanme.nmap.org  ·  10.0.0.0/24  ·  ports: 80,443,8000-8100"
        if ip:
            hint += f"  ·  this Linux system: {ip}"
        tk.Label(self, text=hint, bg=BG, fg=DIM, anchor="w").pack(fill="x")
        self.bar = ttk.Progressbar(self, mode="determinate", style="Scan.Horizontal.TProgressbar")
        self.bar.pack(fill="x", pady=10)

        mid = tk.Frame(self, bg=BG)
        mid.pack(fill="both", expand=True)
        side = tk.Frame(mid, bg=BG)
        side.pack(side="right", padx=(12, 0), anchor="n")
        self.radar = Radar(side)
        self.radar.c.pack()
        tk.Label(side, text="Radar: each blip is an open port", bg=BG, fg=DIM, wraplength=210).pack(pady=6)
        self.tree = make_tree(mid, [("host", "Host", 150), ("port", "Port", 70),
                                    ("state", "State", 80), ("service", "Service", 120)], side="left")
        self.tree.bind("<<TreeviewSelect>>", self.explain)

        foot = tk.Frame(self, bg=BG)
        foot.pack(fill="x", pady=10)
        self.status = tk.StringVar(value="Ready.")
        tk.Label(foot, textvariable=self.status, bg=BG, fg=FG).pack(side="left")
        button(foot, "Save results", self.save, PANEL, FG).pack(side="right")

    def quick(self, target):
        if not self.running:
            self.target.set(target)
            self.ports.set("Quick (top 20)")
            self.toggle()

    def explain(self, _=None):
        sel = self.tree.selection()
        if sel:
            port = int(self.tree.item(sel[0])["values"][1])
            self.mascot.say(f"Port {port}: " + PORT_INFO.get(port, "a service I don't know by heart. Look it up!"),
                            "happy", 10)

    def toggle(self):
        if self.running:
            self.stop.set()
            self.status.set("Stopping...")
            return
        try:
            hosts, ports = parse_targets(self.target.get()), parse_ports(self.ports.get())
        except ValueError as e:
            messagebox.showerror("Check your input", str(e))
            return
        total = len(hosts) * len(ports)
        if total > 100_000 and not messagebox.askyesno(
                "Big scan", f"This will try {total:,} connections and may take a while. Continue?"):
            return
        self.tree.delete(*self.tree.get_children())
        self.stop.clear()
        self.q = queue.Queue()
        self.done, self.total, self.opens, self.nports = 0, total, 0, len(ports)
        self.t_text = self.target.get().strip().lower()
        self.running, self.t0 = True, time.time()
        recolor(self.btn, "Stop", STOP)
        self.bar.configure(maximum=total, value=0)
        self.radar.clear()
        self.radar.active = True
        self.mascot.base("scan")
        self.mascot.say(line("scan"), "scan", 5)
        threading.Thread(target=self.run, args=(hosts, ports), daemon=True).start()
        self.poll()

    def run(self, hosts, ports):
        with ThreadPoolExecutor(max_workers=WORKERS) as ex:
            for h in hosts:
                for p in ports:
                    if self.stop.is_set():
                        break
                    ex.submit(self.probe, h, p)
        self.q.put(("done",))

    def probe(self, host, port):
        if not self.stop.is_set():
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(TIMEOUT)
            try:
                if s.connect_ex((host, port)) == 0:
                    self.q.put(("open", host, port))
            except OSError:
                pass
            finally:
                s.close()
        self.q.put(("tick",))

    def poll(self):
        finished = False
        try:
            while True:
                msg = self.q.get_nowait()
                if msg[0] == "tick":
                    self.done += 1
                elif msg[0] == "open":
                    self.opens += 1
                    _, host, port = msg
                    svc = service_name(port)
                    self.tree.insert("", "end", values=(host, port, "open", svc))
                    self.radar.ping(port)
                    self.mascot.say(line("open", p=port, svc=svc), "happy", 3)
                    self.prog.add("opens")
                else:
                    finished = True
        except queue.Empty:
            pass
        self.bar.configure(value=self.done)
        if finished:
            self.finish()
        else:
            self.status.set(f"Scanning...  {self.done:,}/{self.total:,}  ·  {self.opens} open")
            self.after(60, self.poll)

    def finish(self):
        self.running = False
        self.radar.active = False
        recolor(self.btn, "Scan", ACCENT)
        rows = [(tuple(map(int, self.tree.set(i, "host").split("."))),
                 int(self.tree.set(i, "port")), i) for i in self.tree.get_children()]
        for idx, (_, _, iid) in enumerate(sorted(rows)):
            self.tree.move(iid, "", idx)
        stopped = self.stop.is_set()
        self.status.set(f"{'Stopped' if stopped else 'Done'}: {self.opens} open port(s) in "
                        f"{time.time() - self.t0:.1f}s ({self.done:,} checked)")
        self.mascot.base("idle")
        self.mascot.say(line("done", n=self.opens) if self.opens else line("none"), "happy", 8)
        if not stopped:
            self.prog.add("scans")
            if "scanme.nmap.org" in self.t_text:
                self.prog.add("practice")
            if self.total >= 10000:
                self.prog.add("big_scans")
            if self.nports >= 65535:
                self.prog.add("full_scans")
            self.prog.gain(10 + min(self.opens * 2, 30))

    def save(self):
        rows = [self.tree.item(i)["values"] for i in self.tree.get_children()]
        if not rows:
            messagebox.showinfo("Nothing to save", "Run a scan first.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".txt", initialfile="scan.txt")
        if path:
            with open(path, "w") as f:
                for host, port, state, svc in rows:
                    f.write(f"{host}\t{port}/tcp\t{state}\t{svc}\n")
            own(path)
            self.status.set(f"Saved to {path}")


class DevicesTab(tk.Frame):
    PROBE = (80, 443, 22, 445, 139, 53, 8080, 62078)

    def __init__(self, parent, mascot, prog, on_scan):
        super().__init__(parent, bg=BG)
        self.mascot, self.prog, self.on_scan = mascot, prog, on_scan
        self.q, self.running = queue.Queue(), False
        self.done = self.total = self.found = 0
        bar = tk.Frame(self, bg=BG)
        bar.pack(fill="x", pady=(12, 6))
        tk.Label(bar, text="Network to explore", bg=BG, fg=DIM).grid(row=0, column=0, sticky="w")
        self.target = tk.StringVar(value=local_subnet()[1] or "192.168.1.0/24")
        e = ttk.Entry(bar, textvariable=self.target, width=26, font=("TkDefaultFont", 11))
        e.grid(row=1, column=0, sticky="we", ipady=4)
        e.bind("<Return>", lambda ev: self.go())
        self.btn = button(bar, "Find devices", self.go, tip="Look for devices that answer")
        self.btn.grid(row=1, column=1, padx=(12, 0))
        bar.columnconfigure(0, weight=1)
        tk.Label(self, text="Tip: on a Chromebook, type your home network range (often 192.168.1.0/24 "
                            "or 192.168.0.0/24; check your router or Wi-Fi details).",
                 bg=BG, fg=DIM, anchor="w", wraplength=900, justify="left").pack(fill="x")
        self.bar = ttk.Progressbar(self, mode="determinate", style="Scan.Horizontal.TProgressbar")
        self.bar.pack(fill="x", pady=10)

        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True)
        self.map = NetMap(body, self.pick)
        self.map.c.pack(side="right", padx=(12, 0), anchor="n")
        left = tk.Frame(body, bg=BG)
        left.pack(side="left", fill="both", expand=True)
        self.tree = make_tree(left, [("ip", "Address", 120), ("name", "Name", 170),
                                     ("ports", "Answered on", 110), ("guess", "Looks like", 190)])
        self.tree.bind("<<TreeviewSelect>>", self.on_select)
        foot = tk.Frame(left, bg=BG)
        foot.pack(fill="x", pady=(8, 0))
        self.status = tk.StringVar(value="Ready. Click a device on the map, or double-click it to scan it.")
        tk.Label(foot, textvariable=self.status, bg=BG, fg=FG, anchor="w").pack(side="left")
        button(foot, "Scan selected", self.scan_selected, PANEL, FG,
               tip="Run a quick port scan on the selected device").pack(side="right")

    def pick(self, ip, go):
        if self.tree.exists(ip):
            self.tree.selection_set(ip)
            self.tree.see(ip)
        if go:
            self.scan_selected()

    def on_select(self, _=None):
        sel = self.tree.selection()
        if sel:
            self.map.sel = sel[0]
            self.mascot.say(f"{sel[0]} looks like: {self.tree.set(sel[0], 'guess')}. "
                            "Double-click it on the map to poke it with a scan!", "happy", 8)

    def scan_selected(self):
        sel = self.tree.selection()
        if sel:
            self.on_scan(sel[0])
        else:
            self.mascot.say("Pick a device first! I can't scan thin air.", "idle", 5)

    def go(self):
        if self.running:
            return
        try:
            hosts = parse_targets(self.target.get())
        except ValueError as ex:
            messagebox.showerror("Check your input", str(ex))
            return
        self.tree.delete(*self.tree.get_children())
        self.map.reset()
        self.q, self.done, self.total, self.running = queue.Queue(), 0, len(hosts), True
        self.found = 0
        recolor(self.btn, "Looking...", DIM)
        self.bar.configure(maximum=self.total, value=0)
        self.mascot.base("scan")
        self.mascot.say("Peeking around the neighborhood for devices...", "scan", 5)
        threading.Thread(target=self.work, args=(hosts,), daemon=True).start()
        self.poll()

    def work(self, hosts):
        with ThreadPoolExecutor(max_workers=128) as ex:
            list(ex.map(self.check, hosts))
        self.q.put(("done",))

    def check(self, host):
        alive, hits = False, []
        for p in self.PROBE:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.35)
            try:
                r = s.connect_ex((host, p))
                if r == 0:
                    hits.append(p)
                    alive = True
                elif r == errno.ECONNREFUSED:  # a "no thanks" reply still means someone is home
                    alive = True
            except OSError:
                pass
            finally:
                s.close()
        if alive:
            try:
                name = socket.gethostbyaddr(host)[0]
            except OSError:
                name = "-"
            self.q.put(("dev", host, name, hits))
        self.q.put(("tick",))

    def poll(self):
        finished = False
        try:
            while True:
                m = self.q.get_nowait()
                if m[0] == "tick":
                    self.done += 1
                elif m[0] == "dev":
                    self.found += 1
                    _, host, name, hits = m
                    guess = guess_device(hits)
                    self.tree.insert("", "end", iid=host,
                                     values=(host, name, ", ".join(map(str, hits)) or "refused (alive)", guess))
                    self.map.add(host, guess)
                else:
                    finished = True
        except queue.Empty:
            pass
        self.bar.configure(value=self.done)
        if not finished:
            self.status.set(f"Checking...  {self.done}/{self.total}  ·  {self.found} device(s) so far")
            self.after(80, self.poll)
            return
        self.running = False
        recolor(self.btn, "Find devices", ACCENT)
        self.status.set(f"Done: found {self.found} device(s). Click one on the map!")
        self.mascot.base("idle")
        self.mascot.say(line("devs", n=self.found) if self.found else line("nodevs"), "happy", 8)
        if self.found:
            self.prog.add("devices", self.found)
            self.prog.gain(10 + min(self.found * 3, 40))


class FollowWindow(tk.Toplevel):
    def __init__(self, parent, a, b, segs):
        super().__init__(parent)
        self.title(f"Conversation: {a} and {b}")
        self.configure(bg=BG)
        self.geometry("840x580")
        self.segs, self.hexmode = segs, tk.BooleanVar(value=False)
        sent = sum(len(d) for who, d in segs if who == 0)
        got = sum(len(d) for who, d in segs if who == 1)
        top = tk.Frame(self, bg=BG)
        top.pack(fill="x", padx=14, pady=(12, 6))
        tk.Label(top, text=f"{a}  sent {sent:,} bytes", bg=BG, fg=TAG_ORANGE,
                 font=("TkDefaultFont", 10, "bold")).pack(side="left")
        tk.Label(top, text=f"   {b}  sent {got:,} bytes", bg=BG, fg=OPEN,
                 font=("TkDefaultFont", 10, "bold")).pack(side="left")
        check(top, "Show as hex", self.hexmode, self.render).pack(side="right")
        button(top, "Save as text...", self.save, PANEL, FG).pack(side="right", padx=8)
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=14, pady=(0, 14))
        self.text = tk.Text(body, bg=PANEL, fg=FG, bd=0, highlightthickness=0, font=("TkFixedFont", 10),
                            wrap="word", padx=10, pady=8)
        sb = ttk.Scrollbar(body, orient="vertical", command=self.text.yview)
        self.text.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.text.pack(side="left", fill="both", expand=True)
        self.text.tag_configure("a", foreground=TAG_ORANGE)
        self.text.tag_configure("b", foreground=OPEN)
        self.render()

    def render(self):
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        used = 0
        for who, data in self.segs:
            piece = hexdump(bytes(data)) if self.hexmode.get() else printable(bytes(data))
            used += len(piece)
            if used > 200_000:
                self.text.insert("end", "\n... (shortened)")
                break
            self.text.insert("end", piece + "\n", "a" if who == 0 else "b")
        self.text.configure(state="disabled")

    def save(self):
        path = filedialog.asksaveasfilename(defaultextension=".txt", initialfile="conversation.txt")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                for who, data in self.segs:
                    f.write(("--> " if who == 0 else "<-- ") + printable(bytes(data)) + "\n")
            own(path)


class TrafficTab(tk.Frame):
    def __init__(self, parent, mascot, prog, cap):
        super().__init__(parent, bg=BG)
        self.mascot, self.prog, self.cap = mascot, prog, cap
        self.q, self.sniffer, self.fn, self.rec = queue.Queue(), None, None, None
        self.counts, self.talk = Counter(), Counter()
        self.rate, self.pps, self.xp_acc = deque([0] * 60, maxlen=60), 0, 0
        self.seen_inspect, self.seen_filters, self.menu_pkt = set(), set(), None
        self.quiet = self.busy = 0.0
        self.auto, self.only, self.fun = tk.BooleanVar(value=True), tk.BooleanVar(value=False), tk.BooleanVar(value=True)

        top = tk.Frame(self, bg=BG)
        top.pack(fill="x", pady=(10, 4))
        self.btn = button(top, "Start watching", self.toggle, tip="Listen to the network (needs sudo)")
        self.btn.pack(side="left")
        self.rec_btn = button(top, "● Record", self.toggle_record, PANEL, STOP,
                              tip="Save packets to rolling .pcap files while watching")
        self.rec_btn.pack(side="left", padx=(6, 14))
        button(top, "Open...", self.open_file, PANEL, FG, tip="Open a .pcap or .pcapng file (Ctrl+O)").pack(side="left")
        button(top, "Save / convert...", self.save_as, PANEL, FG,
               tip="Save as .pcap, or convert to CSV / JSON / text (Ctrl+S)").pack(side="left", padx=6)
        button(top, "Follow conversation", self.follow, PANEL, FG,
               tip="Select a TCP packet, then read both sides of its chat").pack(side="left")
        button(top, "Clear", self.clear, PANEL, FG).pack(side="left", padx=6)
        mb = tk.Menubutton(top, text="View ▾", bg=PANEL, fg=FG, activebackground="#34374b", activeforeground=FG,
                           relief="flat", padx=12, pady=4, font=("TkDefaultFont", 10, "bold"), cursor="hand2")
        menu = tk.Menu(mb, tearoff=0, bg=PANEL, fg=FG, activebackground=ACCENT, activeforeground=DARK,
                       selectcolor=ACCENT)
        menu.add_checkbutton(label="Auto-scroll", variable=self.auto)
        menu.add_checkbutton(label="Save only shown packets", variable=self.only)
        menu.add_checkbutton(label="Show animations", variable=self.fun, command=self.toggle_fun)
        mb["menu"] = menu
        mb.pack(side="right")
        self.iface = tk.StringVar(value="All interfaces")
        ttk.Combobox(top, textvariable=self.iface, values=ifaces(), width=14, state="readonly").pack(side="right", padx=8)
        tk.Label(top, text="Listen on", bg=BG, fg=DIM).pack(side="right")

        fr = tk.Frame(self, bg=BG)
        fr.pack(fill="x", pady=(0, 4))
        tk.Label(fr, text="Filter", bg=BG, fg=DIM).pack(side="left")
        self.fvar = tk.StringVar()
        self.fbox = ttk.Combobox(fr, textvariable=self.fvar, values=EXAMPLE_FILTERS, font=("TkDefaultFont", 11))
        self.fbox.pack(side="left", fill="x", expand=True, padx=8, ipady=3)
        self.fbox.bind("<Return>", self.apply_filter)
        self.fbox.bind("<<ComboboxSelected>>", self.apply_filter)
        button(fr, "Apply", self.apply_filter).pack(side="left")
        button(fr, "Clear filter", self.clear_filter, PANEL, FG).pack(side="left", padx=6)

        self.msg = tk.StringVar(value="Not watching yet. Press Start watching, or open a capture file.")
        self.msg_label = tk.Label(self, textvariable=self.msg, bg=BG, fg=DIM, anchor="w")
        self.msg_label.pack(fill="x")

        self.fun_frame = tk.Frame(self, bg=BG)
        self.fun_frame.pack(fill="x", pady=(4, 0))
        self.hw = Highway(self.fun_frame)
        self.hw.c.pack(fill="x")
        row = tk.Frame(self.fun_frame, bg=BG)
        row.pack(fill="x", pady=(2, 0))
        self.talkers = tk.Canvas(row, width=380, height=70, bg=PANEL, highlightthickness=0)
        self.talkers.pack(side="right", padx=(6, 0))
        self.bars = tk.Canvas(row, height=70, bg=PANEL, highlightthickness=0)
        self.bars.pack(side="left", fill="x", expand=True)

        self.legend = tk.Frame(self, bg=BG)
        self.legend.pack(fill="x", pady=4)
        tk.Label(self.legend, text="Click a type to filter:", bg=BG, fg=DIM).pack(side="left", padx=(0, 8))
        self.chips = {}
        for k, col in KIND_COLOR.items():
            lab = tk.Label(self.legend, text=f"{k} 0", bg=col, fg=DARK, padx=8, pady=2, bd=2, relief="flat",
                           cursor="hand2", font=("TkDefaultFont", 9, "bold"))
            lab.pack(side="left", padx=(0, 6))
            lab.bind("<Button-1>", lambda e, kk=k: self.pick_kind(kk))
            self.chips[k] = lab

        self.pw = tk.PanedWindow(self, orient="vertical", bg=BG, sashwidth=8, sashrelief="flat", bd=0)
        self.pw.pack(fill="both", expand=True)
        lf = tk.Frame(self.pw, bg=BG)
        self.pw.add(lf, minsize=120, stretch="always")
        self.tree = make_tree(lf, [("no", "No.", 55), ("time", "Time", 90), ("src", "Source", 160),
                                   ("dst", "Destination", 160), ("kind", "Type", 65), ("size", "Len", 55),
                                   ("info", "Info", 420)])
        for k, col in KIND_COLOR.items():
            self.tree.tag_configure(k, foreground=col)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)
        self.tree.bind("<Button-3>", self.popup)
        self.menu = tk.Menu(self, tearoff=0, bg=PANEL, fg=FG, activebackground=ACCENT, activeforeground=DARK)
        self.menu.add_command(label="Show only this source address", command=lambda: self.quick_filter("src"))
        self.menu.add_command(label="Show only this destination address", command=lambda: self.quick_filter("dst"))
        self.menu.add_command(label="Show only this type", command=lambda: self.quick_filter("kind"))
        self.menu.add_separator()
        self.menu.add_command(label="Follow this conversation", command=self.follow)
        self.menu.add_command(label="Clear filter", command=self.clear_filter)

        df = tk.Frame(self.pw, bg=BG)
        self.pw.add(df, minsize=100, height=190, stretch="never")
        self.hex = tk.Text(df, width=72, bg=PANEL, fg=OPEN, bd=0, highlightthickness=0,
                           font=("TkFixedFont", 9), state="disabled", wrap="none")
        self.hex.pack(side="right", fill="y")
        self.dtree = ttk.Treeview(df, show="tree", selectmode="browse")
        dsb = ttk.Scrollbar(df, orient="vertical", command=self.dtree.yview)
        self.dtree.configure(yscrollcommand=dsb.set)
        dsb.pack(side="right", fill="y")
        self.dtree.pack(side="left", fill="both", expand=True)
        self.dtree.insert("", "end", text="Click a packet above to take it apart, layer by layer!")
        self.poll()
        self.second()

    # ---- view helpers
    def toggle_fun(self):
        if self.fun.get():
            self.fun_frame.pack(fill="x", pady=(4, 0), before=self.legend)
        else:
            self.fun_frame.pack_forget()

    def add_row(self, item):
        ts, _, p = item
        self.tree.insert("", "end", iid=str(p["no"]), tags=(p["kind"],),
                         values=(p["no"], f"{ts - self.cap.t0:.6f}", p["src"], p["dst"], p["kind"],
                                 p["size"], p["info"]))

    def rebuild(self):
        self.tree.delete(*self.tree.get_children())
        fn = self.fn
        rows = [it for it in self.cap.pkts if fn is None or fn(it[2])]
        for it in rows[-MAX_ROWS:]:
            self.add_row(it)
        self.msg.set(f"Showing {min(len(rows), MAX_ROWS):,} of {len(self.cap.pkts):,} packets"
                     + ("  (filter on)" if fn else ""))
        return len(rows)

    def reset_capture(self):
        self.cap.clear()
        self.tree.delete(*self.tree.get_children())
        self.counts.clear()
        self.talk.clear()
        self.seen_inspect.clear()
        self.dtree.delete(*self.dtree.get_children())
        self.dtree.insert("", "end", text="Click a packet above to take it apart, layer by layer!")

    def apply_filter(self, _=None):
        text = self.fvar.get().strip()
        try:
            self.fn = compile_filter(text)
        except ValueError as e:
            self.msg.set(f"Filter problem: {e}")
            self.msg_label.configure(fg=STOP)
            self.mascot.say(line("badfilter"), "idle", 6)
            return
        self.msg_label.configure(fg=DIM)
        shown = self.rebuild()
        if text:
            self.mascot.say(f"Filter on! {shown:,} packet(s) match. Click one to take it apart.", "happy", 6)
            if shown and text.lower() not in self.seen_filters:
                self.seen_filters.add(text.lower())
                self.prog.add("filters")
                self.prog.gain(5)

    def clear_filter(self):
        self.fvar.set("")
        self.apply_filter()

    def pick_kind(self, k):
        self.fvar.set("" if self.fvar.get().strip().lower() == k.lower() else k.lower())
        self.apply_filter()
        self.mascot.say(EXPLAIN[k] + (f" Showing only {k} now. Click it again to see everything."
                                       if self.fvar.get() else ""), "happy", 12)

    def popup(self, e):
        iid = self.tree.identify_row(e.y)
        item = self.cap.by_no.get(int(iid)) if iid else None
        if item:
            self.tree.selection_set(iid)
            self.menu_pkt = item[2]
            self.menu.tk_popup(e.x_root, e.y_root)

    def quick_filter(self, what):
        p = self.menu_pkt
        if p:
            self.fvar.set({"src": f"ip.addr=={p['src']}", "dst": f"ip.addr=={p['dst']}",
                           "kind": p["kind"].lower()}[what])
            self.apply_filter()

    def on_select(self, _=None):
        sel = self.tree.selection()
        item = self.cap.by_no.get(int(sel[0])) if sel else None
        if not item:
            return
        _, raw, pkt = item
        self.dtree.delete(*self.dtree.get_children())
        for title, lines in decode_layers(raw):
            parent = self.dtree.insert("", "end", text=title, open=True)
            for ln in lines:
                self.dtree.insert(parent, "end", text=ln)
        self.hex.configure(state="normal")
        self.hex.delete("1.0", "end")
        self.hex.insert("end", hexdump(raw))
        self.hex.configure(state="disabled")
        self.mascot.say(EXPLAIN.get(pkt["kind"], EXPLAIN["Other"]) + " Check the layers below!", "happy", 10)
        if sel[0] not in self.seen_inspect:
            self.seen_inspect.add(sel[0])
            self.prog.add("inspects")
            self.prog.gain(1)

    # ---- follow a conversation
    def follow(self):
        sel = self.tree.selection()
        item = self.cap.by_no.get(int(sel[0])) if sel else None
        t = tcp_payload(item[1]) if item else None
        if not t:
            self.mascot.say("Pick a TCP or web packet first. I can't follow a ghost!", "idle", 6)
            return
        a, b = (t[0], t[1]), (t[2], t[3])
        segs, seen = [], set()
        for _, raw, _ in self.cap.pkts:
            u = tcp_payload(raw)
            if not u or not u[5] or {(u[0], u[1]), (u[2], u[3])} != {a, b}:
                continue
            who = 0 if (u[0], u[1]) == a else 1
            if (who, u[4]) in seen:  # skip retransmissions
                continue
            seen.add((who, u[4]))
            if segs and segs[-1][0] == who:
                segs[-1][1] += u[5]
            else:
                segs.append([who, bytearray(u[5])])
        if not segs:
            self.mascot.say("That conversation has no data yet, just handshakes. Pick a busier one!", "idle", 7)
            return
        FollowWindow(self, f"{a[0]}:{a[1]}", f"{b[0]}:{b[1]}", segs)
        self.mascot.say(line("tls") if 443 in (a[1], b[1]) else line("plain"), "happy", 9)
        self.prog.add("follows")
        self.prog.gain(15)

    # ---- live capture and recording
    def toggle(self):
        if self.sniffer:
            self.stop_record()
            self.sniffer.halt.set()
            self.sniffer = None
            self.hw.watching = False
            recolor(self.btn, "Start watching", ACCENT)
            self.msg.set(f"Stopped. {len(self.cap.pkts):,} packets captured. Use Save / convert to keep them.")
            self.mascot.base("idle")
            return
        if self.cap.pkts and not messagebox.askyesno(
                "Start a new capture?", "This clears the packets you have now. Save them first if you want "
                                        "to keep them. Continue?"):
            return
        iface = None if self.iface.get() == "All interfaces" else self.iface.get()
        q = queue.Queue()
        try:
            s = Sniffer(q, iface)
        except PermissionError:
            messagebox.showinfo(
                "Special permission needed",
                "Watching traffic needs extra permission.\n\nClose PortScope and start it like this:\n\n"
                "    sudo -E python3 portscope5.py\n\n"
                "Note: on a Chromebook, Linux lives in its own little network bubble, so you'll see "
                "this Linux system's traffic, not every device in your home.")
            return
        except (AttributeError, OSError) as e:
            messagebox.showerror("Can't watch traffic", f"This computer doesn't allow it: {e}")
            return
        self.q = q
        self.reset_capture()
        s.start()
        self.sniffer = s
        self.hw.watching = True
        recolor(self.btn, "Stop watching", STOP)
        self.msg.set("Watching... try opening a website in Chrome or running a scan!")
        self.mascot.base("scan")
        self.mascot.say(line("watch"), "scan", 8)

    def toggle_record(self):
        if self.rec:
            self.stop_record()
            return
        if not self.sniffer:
            self.mascot.say("Press Start watching first, then I can record!", "idle", 6)
            return
        folder = filedialog.askdirectory(title="Pick a folder for the recording", initialdir=os.path.expanduser("~"))
        if not folder:
            return
        self.rec = RollingWriter(folder)
        recolor(self.rec_btn, "■ Stop recording", STOP, DARK)
        self.msg.set(f"Recording to {folder}: a new file every {ROLL_PACKETS:,} packets, keeping the last {ROLL_KEEP}.")
        self.mascot.say(line("rec"), "scan", 8)

    def stop_record(self):
        if not self.rec:
            return
        total, files = self.rec.total, len(self.rec.files)
        self.rec.close()
        self.rec = None
        recolor(self.rec_btn, "● Record", PANEL, STOP)
        self.msg.set(f"Recording finished: {total:,} packets in {files} file(s).")
        if total:
            self.prog.add("recordings")
            self.prog.add("recorded", total)
            self.prog.gain(20 + min(total // 500, 30))

    def clear(self):
        self.reset_capture()
        self.msg.set("Cleared.")

    def poll(self):
        n, last, dns_n, icmp_n = 0, None, 0, 0
        now = time.time()
        try:
            while n < 150:
                ts, raw, pkt, way = self.q.get_nowait()
                n += 1
                item = self.cap.add(ts, raw, pkt)
                kind = pkt["kind"]
                self.counts[kind] += 1
                self.pps += 1
                if self.rec:
                    try:
                        self.rec.write(ts, raw)
                    except OSError as e:
                        self.stop_record()
                        self.mascot.say(f"Recording hit a snag: {e}", "idle", 8)
                if way == "sent":
                    self.talk[pkt["dst"]] += 1
                elif way == "got":
                    self.talk[pkt["src"]] += 1
                if n <= 8:
                    self.hw.send(kind, way)
                if kind == "DNS" and pkt["info"].startswith("Asking"):
                    dns_n += 1
                elif kind == "ICMP":
                    icmp_n += 1
                if kind not in self.prog.kinds:
                    self.prog.add_kind(kind)
                    if now > self.quiet:
                        self.quiet = now + 10
                        self.mascot.say(f"Look, my first {kind} packet! {EXPLAIN[kind]}", "happy", 10)
                if self.fn is None or self.fn(pkt):
                    self.add_row(item)
                    last = str(pkt["no"])
        except queue.Empty:
            pass
        if n:
            self.prog.add("packets", n)
            self.xp_acc += n
            while self.xp_acc >= 50:
                self.xp_acc -= 50
                self.prog.gain(1)
            if dns_n:
                self.prog.add("dns", dns_n)
            if icmp_n:
                self.prog.add("icmp", icmp_n)
        if last:
            kids = self.tree.get_children()
            if len(kids) > MAX_ROWS:
                self.tree.delete(*kids[:500])
            if self.auto.get():
                self.tree.see(last)
        cur = self.fvar.get().strip().lower()
        for k, lab in self.chips.items():
            lab.configure(text=f"{k} {self.counts[k]}", relief="sunken" if cur == k.lower() else "flat")
        self.after(50, self.poll)

    def second(self):
        v = self.pps
        self.rate.append(v)
        self.pps = 0
        self.prog.set_max("peak_pps", v)
        if self.sniffer:
            self.prog.add("watch_secs")
        if v > 80 and time.time() > self.busy:
            self.busy = time.time() + 30
            self.mascot.say(line("busy"), "happy", 6)
        if self.fun.get():
            small = ("TkDefaultFont", 8)
            c, w = self.bars, max(self.bars.winfo_width(), 300)
            c.delete("all")
            peak, bw = max(self.rate), w / 60
            for i, r in enumerate(self.rate):
                h = r / max(peak, 5) * 42
                c.create_rectangle(i * bw + 1, 66 - h, (i + 1) * bw - 1, 66, fill=ACCENT, outline="")
            c.create_text(8, 9, anchor="w", fill=DIM, font=small,
                          text=f"packets per second, last minute (busiest second: {peak})")
            t = self.talkers
            t.delete("all")
            t.create_text(8, 9, anchor="w", fill=DIM, font=small, text="busiest addresses")
            top = self.talk.most_common(4)
            for i, (ip, cnt) in enumerate(top):
                y = 20 + i * 12
                t.create_rectangle(8, y, 8 + 100 * cnt / top[0][1], y + 9, fill=PURP, outline="")
                t.create_text(116, y + 4, anchor="w", fill=FG, font=small, text=f"{ip}  ({where(ip)})  ·  {cnt}")
        self.after(1000, self.second)

    # ---- pcap files
    def load_into(self, cap, path):
        for ts, raw in read_capture(path):
            pkt = parse_packet(raw)
            if pkt:
                cap.add(ts, raw, pkt)

    def open_file(self):
        path = filedialog.askopenfilename(title="Open a capture file", filetypes=OPEN_TYPES)
        if not path:
            return
        tmp = Capture()
        try:
            self.load_into(tmp, path)
        except (OSError, ValueError, struct.error) as e:
            messagebox.showerror("Can't open that file", str(e))
            return
        if self.sniffer:
            self.toggle()
        self.reset_capture()
        self.cap.pkts, self.cap.by_no, self.cap.n, self.cap.t0 = tmp.pkts, tmp.by_no, tmp.n, tmp.t0
        for _, _, p in self.cap.pkts:
            self.counts[p["kind"]] += 1
            self.talk[p["src"]] += 1
            self.talk[p["dst"]] += 1
        self.rebuild()
        self.msg.set(f"Opened {os.path.basename(path)}: {len(self.cap.pkts):,} packets. {self.msg.get()}")
        self.mascot.say(line("opened"), "happy", 10)
        self.prog.add("pcap_opens")
        self.prog.gain(25)

    def save_as(self):
        items = self.cap.pkts
        if self.only.get() and self.fn:
            items = [it for it in items if self.fn(it[2])]
        if not items:
            messagebox.showinfo("Nothing to save", "Capture some packets first, or open a file.")
            return
        path = filedialog.asksaveasfilename(title="Save or convert", defaultextension=".pcap",
                                            filetypes=SAVE_TYPES, initialfile="capture.pcap")
        if path:
            self.finish_save(path, items)

    def finish_save(self, path, items):
        try:
            kind = save_items(path, items)
        except OSError as e:
            messagebox.showerror("Couldn't save", str(e))
            return
        self.msg.set(f"Saved {len(items):,} packets to {path}")
        if kind == "pcap":
            self.prog.add("pcap_saves")
            self.prog.gain(25)
            self.mascot.say(line("saved"), "happy", 8)
        else:
            self.prog.add("exports")
            self.prog.gain(20)
            self.mascot.say(line("converted"), "happy", 8)

    def convert(self):
        src = filedialog.askopenfilename(title="Pick a capture to convert", filetypes=OPEN_TYPES)
        if not src:
            return
        tmp = Capture()
        try:
            self.load_into(tmp, src)
        except (OSError, ValueError, struct.error) as e:
            messagebox.showerror("Can't open that file", str(e))
            return
        if not tmp.pkts:
            messagebox.showinfo("Nothing to convert", "I couldn't read any packets from that file.")
            return
        out = filedialog.asksaveasfilename(title="Convert to...", defaultextension=".csv", filetypes=SAVE_TYPES,
                                           initialfile=os.path.splitext(os.path.basename(src))[0] + ".csv")
        if out:
            self.finish_save(out, tmp.pkts)


class StatsTab(tk.Frame):
    def __init__(self, parent, cap, prog):
        super().__init__(parent, bg=BG)
        self.cap, self.prog = cap, prog
        top = tk.Frame(self, bg=BG)
        top.pack(fill="x", pady=(12, 6))
        button(top, "Refresh stats", self.refresh).pack(side="left")
        self.summary = tk.StringVar(value="Capture some packets (or open a file), then press Refresh.")
        tk.Label(top, textvariable=self.summary, bg=BG, fg=FG).pack(side="left", padx=12)
        self.canvas = tk.Canvas(self, height=210, bg=PANEL, highlightthickness=0)
        self.canvas.pack(fill="x")
        tk.Label(self, text="Conversations: who talked to whom", bg=BG, fg=DIM, anchor="w").pack(fill="x", pady=(10, 2))
        self.tree = make_tree(self, [("a", "Address A", 250), ("b", "Address B", 250),
                                     ("pk", "Packets", 90), ("by", "Bytes", 100)])

    def refresh(self):
        items, c = self.cap.pkts, self.canvas
        c.delete("all")
        self.tree.delete(*self.tree.get_children())
        if not items:
            self.summary.set("No packets yet.")
            return
        total, size = len(items), sum(len(r) for _, r, _ in items)
        t0, dur = items[0][0], items[-1][0] - items[0][0]
        self.summary.set(f"{total:,} packets  ·  {size:,} bytes  ·  {dur:.1f} seconds  ·  "
                         f"{total / max(dur, 0.001):.1f} packets/sec")
        small = ("TkDefaultFont", 9)
        c.create_text(10, 12, anchor="w", fill=DIM, font=small, text="Packet types")
        kinds = Counter(p["kind"] for _, _, p in items)
        for i, (k, n) in enumerate(kinds.most_common()):
            y, bw = 28 + i * 24, n / total * 180
            c.create_text(10, y + 8, anchor="w", text=k, fill=FG, font=small)
            c.create_rectangle(64, y, 64 + bw, y + 16, fill=KIND_COLOR[k], outline="")
            c.create_text(70 + bw, y + 8, anchor="w", fill=FG, font=small, text=f"{n:,} ({n / total:.0%})")
        ox, w = 400, max(c.winfo_width(), 800)
        c.create_text(ox, 12, anchor="w", fill=DIM, font=small,
                      text="Packets over time (like Wireshark's I/O graph)")
        buckets = min(120, max(1, int(dur) + 1))
        size_b = max(dur, 0.001) / buckets
        io = Counter(min(int((ts - t0) / size_b), buckets - 1) for ts, _, _ in items)
        peak, bw = max(io.values()), (w - ox - 20) / buckets
        for i in range(buckets):
            h = io[i] / peak * 150
            c.create_rectangle(ox + i * bw, 195 - h, ox + (i + 1) * bw - 1, 195, fill=ACCENT, outline="")
        c.create_text(ox, 203, anchor="w", fill=DIM, font=small, text="0s")
        c.create_text(w - 20, 203, anchor="e", fill=DIM, font=small,
                      text=f"{dur:.1f}s  (tallest bar: {peak:,} packets)")
        pk, by = Counter(), Counter()
        for _, raw, p in items:
            key = tuple(sorted((p["src"], p["dst"])))
            pk[key] += 1
            by[key] += len(raw)
        for (a, b), n in pk.most_common(300):
            self.tree.insert("", "end", values=(a, b, n, by[(a, b)]))
        self.prog.add("stats_views")
        self.prog.gain(2)


class QuizTab(tk.Frame):
    def __init__(self, parent, mascot, prog):
        super().__init__(parent, bg=BG)
        self.mascot, self.prog = mascot, prog
        self.deck, self.i, self.score, self.answered = [], 0, 0, True
        self.head = tk.Label(self, text="Fox Quiz", bg=BG, fg=ACCENT, font=("TkDefaultFont", 11, "bold"))
        self.head.pack(anchor="w", pady=(24, 4))
        self.question = tk.Label(self, bg=BG, fg=FG, font=("TkDefaultFont", 16, "bold"), wraplength=820,
                                 justify="left",
                                 text="Ready to test what you've learned? Five questions, and Rusty cheers you on!")
        self.question.pack(anchor="w", pady=(0, 16))
        self.optf = tk.Frame(self, bg=BG)
        self.optf.pack(fill="x")
        self.opts = [button(self.optf, "", lambda i=i: self.pick(i), PANEL, FG) for i in range(4)]
        self.info = tk.Label(self, bg=BG, fg=ACCENT, wraplength=820, justify="left", font=("TkDefaultFont", 11))
        self.info.pack(anchor="w", pady=12)
        self.go = button(self, "Start quiz", self.start)
        self.go.pack(anchor="w")

    def start(self):
        self.deck = random.sample(QUIZ, 5)
        self.i = self.score = 0
        self.show()

    def show(self):
        q = self.deck[self.i]
        self.answered = False
        self.head.configure(text=f"Question {self.i + 1} of 5")
        self.question.configure(text=q[0])
        for b, text in zip(self.opts, q[1]):
            recolor(b, text, PANEL, FG)
            b.configure(anchor="w")
            b.pack(fill="x", pady=4, ipady=6)
        self.info.configure(text="")
        self.go.pack_forget()

    def pick(self, i):
        if self.answered or not self.deck:
            return
        self.answered = True
        q = self.deck[self.i]
        for j, b in enumerate(self.opts):
            if j == q[2]:
                recolor(b, bg=ACCENT, fg=DARK)
            elif j == i:
                recolor(b, bg=STOP, fg=DARK)
        if i == q[2]:
            self.score += 1
            self.prog.gain(10)
            self.mascot.say(line("right") + " " + q[3], "happy", 9)
        else:
            self.mascot.say(line("wrong") + " " + q[3], "idle", 9)
        self.info.configure(text=q[3])
        recolor(self.go, "See my score" if self.i == 4 else "Next question")
        self.go.configure(command=self.next_q)
        self.go.pack(anchor="w")

    def next_q(self):
        self.i += 1
        self.show() if self.i < 5 else self.finish()

    def finish(self):
        for b in self.opts:
            b.pack_forget()
        msg = "Amazing, you're a network pro!" if self.score >= 4 else "Good start! Scan, watch, and try again."
        self.head.configure(text="Quiz complete!")
        self.question.configure(text=f"You scored {self.score} out of 5. {msg}")
        self.info.configure(text="")
        recolor(self.go, "Play again")
        self.go.configure(command=self.start)
        self.mascot.say(f"You got {self.score}/5! {msg}", "happy", 8)
        self.prog.add("quizzes")
        self.prog.gain(5)
        if self.score == 5:
            self.prog.add("perfect")
            self.prog.gain(25)


class RewardsTab(tk.Frame):
    def __init__(self, parent, prog):
        super().__init__(parent, bg=BG)
        self.prog = prog
        head = tk.Frame(self, bg=BG)
        head.pack(fill="x", pady=(14, 6))
        tk.Label(head, text="Today's challenges", bg=BG, fg=ACCENT, font=("TkDefaultFont", 12, "bold")).pack(side="left")
        self.streak = tk.Label(head, bg=BG, fg=YEL)
        self.streak.pack(side="right")
        cards = tk.Frame(self, bg=BG)
        cards.pack(fill="x")
        self.cards = []
        for i in range(3):
            f = tk.Frame(cards, bg=PANEL, padx=14, pady=10)
            f.pack(side="left", fill="both", expand=True, padx=(0 if i == 0 else 8, 0))
            title = tk.Label(f, bg=PANEL, fg=FG, wraplength=250, justify="left", anchor="w", height=2,
                             font=("TkDefaultFont", 10, "bold"))
            title.pack(fill="x")
            bar = tk.Canvas(f, height=12, bg=BG, highlightthickness=0)
            bar.pack(fill="x", pady=6)
            info = tk.Label(f, bg=PANEL, fg=DIM, anchor="w")
            info.pack(fill="x")
            self.cards.append((title, bar, info))
        tk.Label(self, text="Trophies", bg=BG, fg=ACCENT, font=("TkDefaultFont", 12, "bold")).pack(anchor="w", pady=(16, 4))
        self.tree = make_tree(self, [("b", "Badge", 210), ("t", "Tier", 70), ("p", "Progress", 120),
                                     ("d", "How to earn it", 420)])
        self.tree.tag_configure("got", foreground=YEL)
        self.tree.tag_configure("lock", foreground=DIM)
        for b in sorted(BADGES, key=lambda b: (TIER_RANK[b[3]], b[1])):
            self.tree.insert("", "end", iid=b[0], values=("", "", "", ""))
        self.refresh()
        self.loop()

    def loop(self):
        if self.winfo_ismapped():
            self.refresh()
        self.after(1000, self.loop)

    def refresh(self):
        p = self.prog
        s = p.streak_now()
        self.streak.configure(text=f"Streak: {s} day{'s' if s != 1 else ''}  (finish a challenge each day to keep it)")
        for (title, bar, info), (text, cur, target, xp, done) in zip(self.cards, p.daily_rows()):
            title.configure(text=("★ " if done else "") + text, fg=ACCENT if done else FG)
            bar.delete("all")
            bar.create_rectangle(0, 0, max(bar.winfo_width(), 100) * cur / target, 12,
                                 fill=ACCENT if done else OPEN, outline="")
            info.configure(text=f"{cur}/{target}  ·  reward +{xp} XP" + ("  ·  done!" if done else ""))
        for b in BADGES:
            got = b[0] in p.have
            hidden = len(b) > 6 and b[6] and not got
            prog = "-" if hidden else f"{min(p.stats[b[4]], b[5]):,}/{b[5]:,}"
            self.tree.item(b[0], tags=("got" if got else "lock",),
                           values=(("★ " if got else "☆ ") + ("???" if hidden else b[1]), b[3].title(),
                                   "done!" if got else prog, "A secret... keep exploring!" if hidden else b[2]))


# ---------------------------------------------------------------- main window
class App:
    def __init__(self, root):
        self.root = root
        root.title("PortScope 5")
        root.geometry("1100x800")
        root.minsize(980, 680)
        root.configure(bg=BG)
        setup_style(root)
        header = tk.Frame(root, bg=BG)
        header.pack(fill="x", padx=16, pady=(12, 2))
        self.graffiti = Graffiti(header, self.tag_tapped)
        self.mascot = Mascot(header)
        self.mascot.frame.pack(side="left", fill="x", expand=True)
        self.prog = Progress(root, self.mascot, lambda: self.nb.select(self.rewards))
        self.prog.frame.pack(fill="x", padx=16, pady=(2, 4))
        self.cap = Capture()
        self.nb = nb = ttk.Notebook(root)
        nb.pack(fill="both", expand=True, padx=16, pady=(4, 12))
        self.scan = ScanTab(nb, self.mascot, self.prog)
        self.devices = DevicesTab(nb, self.mascot, self.prog, self.scan_device)
        self.traffic = TrafficTab(nb, self.mascot, self.prog, self.cap)
        self.stats = StatsTab(nb, self.cap, self.prog)
        self.quiz = QuizTab(nb, self.mascot, self.prog)
        self.rewards = RewardsTab(nb, self.prog)
        for tab, name in ((self.scan, "Scan ports"), (self.devices, "Find devices"),
                          (self.traffic, "Watch traffic"), (self.stats, "Stats"),
                          (self.quiz, "Fox quiz"), (self.rewards, "Rewards")):
            nb.add(tab, text=f"  {name}  ")
        nb.bind("<<NotebookTabChanged>>", lambda e: self.stats.refresh() if nb.select() == str(self.stats) else None)

        self.compact = tk.BooleanVar(value=False)
        opts = dict(bg=PANEL, fg=FG, activebackground=ACCENT, activeforeground=DARK, relief="flat")
        menubar = tk.Menu(root, **opts)
        filem = tk.Menu(menubar, tearoff=0, **opts)
        filem.add_command(label="Open capture file...", accelerator="Ctrl+O", command=self.traffic.open_file)
        filem.add_command(label="Save / convert capture...", accelerator="Ctrl+S", command=self.traffic.save_as)
        filem.add_command(label="Convert a file (pcap to csv/json/txt)...", command=self.traffic.convert)
        filem.add_separator()
        filem.add_command(label="Save scan results...", command=self.scan.save)
        filem.add_separator()
        filem.add_command(label="Quit", command=self.close)
        viewm = tk.Menu(menubar, tearoff=0, selectcolor=ACCENT, **opts)
        viewm.add_checkbutton(label="Compact mode (hide wall and animations)", variable=self.compact,
                              command=self.set_compact)
        viewm.add_command(label="Go to filter box", accelerator="Ctrl+L", command=self.focus_filter)
        helpm = tk.Menu(menubar, tearoff=0, **opts)
        helpm.add_command(label="Meet Rusty", command=lambda: self.mascot.say(
            "I'm Rusty! I sniff out open ports, spot devices and explain every packet. Level up and I get "
            "accessories. Leave me alone too long and I nap.", "happy", 10))
        helpm.add_command(label="Meet Nickthefox", command=lambda: self.mascot.say(
            "That's Nickthefox's tag on the wall. Try tapping it. Fresh paint!", "happy", 8))
        helpm.add_command(label="Filter cheat sheet", command=lambda: messagebox.showinfo(
            "Filter cheat sheet",
            "Type these in the Filter box on the Watch traffic tab:\n\n  dns\n  tcp and port==443\n"
            "  ip.addr==192.168.1.10\n  udp or icmp\n  not arp\n  len>1000\n  google   (any packet mentioning it)\n\n"
            "Use and / or / not. Right-click a packet for one-click filters and Follow conversation."))
        helpm.add_command(label="How to capture packets", command=lambda: messagebox.showinfo(
            "Capturing packets",
            "Run PortScope with:\n\n    sudo -E python3 portscope5.py\n\nThen open the 'Watch traffic' tab "
            "and press Start watching.\n\nOn a Chromebook you'll see traffic from this Linux system only."))
        helpm.add_command(label="About", command=lambda: messagebox.showinfo(
            "About PortScope 5",
            "A tiny nmap + Wireshark for learning.\nOnly scan or watch networks you own or have permission to test."))
        menubar.add_cascade(label="File", menu=filem)
        menubar.add_cascade(label="View", menu=viewm)
        menubar.add_cascade(label="Help", menu=helpm)
        root.config(menu=menubar)

        for key, fn in (("<Control-o>", self.traffic.open_file), ("<Control-s>", self.traffic.save_as),
                        ("<Control-l>", self.focus_filter)):
            root.bind_all(key, lambda e, f=fn: f())
        for i in range(6):
            root.bind_all(f"<Control-Key-{i + 1}>", lambda e, i=i: nb.select(i))
        for ev in ("<Motion>", "<Key>", "<Button>"):
            root.bind_all(ev, self.mascot.poke, add="+")
        root.protocol("WM_DELETE_WINDOW", self.close)

    def scan_device(self, ip):
        self.nb.select(self.scan)
        self.scan.quick(ip)

    def focus_filter(self):
        self.nb.select(self.traffic)
        self.traffic.fbox.focus_set()

    def set_compact(self):
        if self.compact.get():
            self.graffiti.c.pack_forget()
        else:
            self.graffiti.c.pack(side="right", padx=(10, 0), before=self.mascot.frame)
        self.traffic.fun.set(not self.compact.get())
        self.traffic.toggle_fun()

    def tag_tapped(self):
        self.prog.add("tags")
        self.mascot.say(line("tap"), "happy", 4)

    def close(self):
        self.traffic.stop_record()
        self.prog.save()
        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    App(root)
    root.mainloop()
