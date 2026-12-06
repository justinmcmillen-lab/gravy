#!/usr/bin/env python3
"""
Gravy - goes with your Biscuit.
By Justin McMillen

A CardputerZero app that drives a Biscuit Pro wardriver over Bluetooth LE
(Biscuit's published 3rd-party GATT protocol), tags results with GPS from the
Cap LoRa-1262 or a USB GPS dongle, logs WiGLE CSV files, shows Biscuit Node
results, and chats over LoRa on MeshCore (incl. Squatch Mesh) or Meshtastic.

Keys
  F X    up / down (the arrows printed on those keys)
  C      right: open, or explain the picked thing (actions + a lesson)
  Z      left: back.  Hold Shift for F/Z/X/C's old jobs (hunt, zones, cycle).
  ?      explain the screen you're on.   Home > Learn about signals: lessons
  SPACE  start / stop scanning   M mode   T theme   N LoRa network   S sound
  1-9 0  jump to a screen (Dash WiFi BT Pro GPS LoRa Upload Radar Alerts Hunt)
  A Sky (aircraft)   R Radio (SDR)   V sound settings   I mark as mine
  Q      quit
"""

import argparse
import asyncio
import csv
import glob
import json
import math
import os
import queue
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from PIL import Image, ImageDraw, ImageFont

APP_NAME = "Gravy"
APP_VERSION = "0.27.2"
W, H = 320, 170

# ---------------------------------------------------------------- Biscuit GATT
SERVICE_UUID = "4fafc201-1fb5-459e-8fcc-c5c9c331914b"
CMD_UUID = "beb5483e-36e1-4688-b7f5-ea07361b26a8"
RSP_UUID = "beb5483e-36e1-4688-b7f5-ea07361b26a9"
STATUS_UUID = "beb5483e-36e1-4688-b7f5-ea07361b26aa"
SETTINGS_UUID = "beb5483e-36e1-4688-b7f5-ea07361b26ab"
FW_UUID = "00002a26-0000-1000-8000-00805f9b34fb"
SW_UUID = "00002a28-0000-1000-8000-00805f9b34fb"
SERIAL_UUID = "00002a25-0000-1000-8000-00805f9b34fb"
MODEL_UUID = "00002a24-0000-1000-8000-00805f9b34fb"

# Scan modes offered in the menu (all passive / detection modes).
MODES = [
    ("Wardrive All", "wardriveall", "WiFi 2.4+5 GHz, Bluetooth, Flock"),
    ("WiFi 2.4 GHz", "wardrive", "2.4 GHz access points only"),
    ("WiFi 5 GHz", "wardrive5g", "5 GHz access points only"),
    ("Bluetooth", "btwardrive", "Classic + BLE devices"),
    ("BT + Flock", "btflockwardrive", "Bluetooth and Flock combined"),
    ("Flock only", "flockwardrive", "Flock cameras only"),
    ("AirTag scan", "sniffbt:type=airtag", "Apple AirTags nearby"),
    ("Flipper scan", "sniffbt:type=flipper", "Flipper Zero devices"),
    ("Skimmer scan", "sniffskim", "Bluetooth card skimmers"),
    ("Pwnagotchi scan", "sniffpwn", "Pwnagotchis nearby (name, pwnd count)"),
    ("Pineapple scan", "sniffpinescan", "WiFi Pineapples incl. Pager (rogue APs)"),
    ("Flock IE scan", "flocksig:require_oui=true,band=both,full_sweep=false",
     "Flock WiFi fingerprint (C5 v1.5.8+)"),
]
WARDRIVE_CMDS = {"wardriveall", "wardrive", "wardrive5g", "btwardrive",
                 "btflockwardrive", "flockwardrive"}

STATUS_NAMES = {0: "Booting", 1: "Ready", 2: "Busy", 3: "OK", 4: "Warning",
                5: "Error", 6: "Done"}

AUTH_MAP = {
    "[OPEN]": "[ESS]",
    "[WEP]": "[WEP][ESS]",
    "[WPA_PSK]": "[WPA-PSK-CCMP][ESS]",
    "[WPA_ENTERPRISE]": "[WPA-EAP-CCMP][ESS]",
    "[WPA2_PSK]": "[WPA2-PSK-CCMP][ESS]",
    "[WPA_WPA2_PSK]": "[WPA-PSK-CCMP][WPA2-PSK-CCMP][ESS]",
    "[WPA2_ENTERPRISE]": "[WPA2-EAP-CCMP][ESS]",
    "[WPA3_PSK]": "[WPA3-SAE-CCMP][ESS]",
    "[WPA3_ENTERPRISE]": "[WPA3-EAP-CCMP][ESS]",
    "[WPA2_WPA3_PSK]": "[WPA2-PSK-CCMP][WPA3-SAE-CCMP][ESS]",
    "[WPA2_WPA3_ENTERPRISE]": "[WPA2-EAP-CCMP][WPA3-EAP-CCMP][ESS]",
    "[OWE]": "[OWE][ESS]",
    "[WAPI_PSK]": "[WAPI-PSK][ESS]",
}
SEC_SHORT = {
    "[OPEN]": "OPEN", "[WEP]": "WEP", "[WPA_PSK]": "WPA", "[WPA_ENTERPRISE]": "WPA-E",
    "[WPA2_PSK]": "WPA2", "[WPA_WPA2_PSK]": "WPA/2", "[WPA2_ENTERPRISE]": "WPA2-E",
    "[WPA3_PSK]": "WPA3", "[WPA3_ENTERPRISE]": "WPA3-E", "[WPA2_WPA3_PSK]": "WPA2/3",
    "[WPA2_WPA3_ENTERPRISE]": "W2/3-E", "[OWE]": "OWE", "[WAPI_PSK]": "WAPI",
}
FLOCK_STRONG = {"MFR", "NAME", "WPROBE"}

# Known-device signatures, built from public registry facts (IEEE MAC prefixes,
# Bluetooth SIG company IDs) and published SSID / device-name patterns.
# conf: "high" or "low". Add your own in ~/.config/gravy/signatures.json.
CATEGORIES = {
    "police": "Police gear", "tracker": "Tracker", "glasses": "Camera glasses",
    "skimmer": "Card skimmer", "drone": "Drone", "camera": "Camera", "tool": "Hacker tool",
}
SIGNATURES = [
    dict(id="axon", label="Axon body cam/Taser", cat="police", conf="high",
         oui=["00:25:DF"], company=[0x034D]),
    dict(id="axon-pair", label="Axon body cam (pairing)", cat="police", conf="high",
         ssid_prefix=["AB2-", "AB3-", "AB4-", "AXON-"]),
    dict(id="axon-oui2", label="Axon device?", cat="police", conf="low", oui=["E4:05:40", "28:24:FF"]),
    dict(id="meta", label="Meta smart glasses", cat="glasses", conf="high",
         company=[0x0D53], name_prefix=["Ray-Ban", "Wayfarer", "Oakley Meta"]),
    dict(id="airtag", label="AirTag / Find My", cat="tracker", conf="high", name_prefix=["AirTag"]),
    dict(id="tile", label="Tile tracker", cat="tracker", conf="low", name_prefix=["Tile"]),
    dict(id="chipolo", label="Chipolo tracker", cat="tracker", conf="low", name_prefix=["CHIPOLO", "Chipolo"]),
    dict(id="smarttag", label="Samsung SmartTag", cat="tracker", conf="low",
         name_contains=["SmartTag"]),
    dict(id="skimmer", label="Possible card skimmer", cat="skimmer", conf="low",
         name_prefix=["HC-05", "HC-06", "HC-03", "RN42", "BT04-A"]),
    dict(id="flipper", label="Flipper Zero", cat="tool", conf="high", name_prefix=["Flipper "]),
    dict(id="pwnagotchi", label="Pwnagotchi", cat="tool", conf="high", mac=["DE:AD:BE:EF:DE:AD"]),
    dict(id="pineapple", label="WiFi Pineapple", cat="tool", conf="high", oui=["00:13:37"],
         ssid_prefix=["Pineapple_"]),
    dict(id="pineapple-oui2", label="WiFi Pineapple", cat="tool", conf="low", oui=["0C:EF:AF"]),
    dict(id="dji", label="DJI drone", cat="drone", conf="low", ssid_prefix=["DJI-", "DJI_", "Mavic", "MAVIC"]),
    dict(id="tello", label="Tello drone", cat="drone", conf="high", ssid_prefix=["TELLO-"]),
    dict(id="skydio", label="Skydio drone", cat="drone", conf="low", ssid_contains=["Skydio", "SKYDIO"]),
    dict(id="parrot", label="Parrot drone", cat="drone", conf="low", ssid_prefix=["ANAFI", "Anafi", "Bebop"]),
    dict(id="ring", label="Ring camera (setup)", cat="camera", conf="low", ssid_prefix=["Ring-", "Ring Setup"]),
]


def load_signatures():
    sigs = [dict(x) for x in SIGNATURES]
    path = os.path.join(CONFIG_DIR, "signatures.json")
    try:
        with open(path) as f:
            extra = json.load(f)
        for x in extra if isinstance(extra, list) else []:
            if isinstance(x, dict) and x.get("label"):
                x.setdefault("id", x["label"].lower())
                x.setdefault("cat", "camera")
                x.setdefault("conf", "low")
                if isinstance(x.get("company"), list):
                    x["company"] = [int(c, 16) if isinstance(c, str) else int(c) for c in x["company"]]
                sigs.append(x)
    except (OSError, ValueError):
        pass
    for x in sigs:
        x["oui"] = [o.upper()[:8] for o in x.get("oui", [])]
        x["mac"] = [m.upper() for m in x.get("mac", [])]
    return sigs


def classify(sigs, kind, mac, name, payload=""):
    """Return the best matching signature dict, or None.
    kind: 'wifi' (name = SSID) or 'bt' (name = advertised name)."""
    mac = (mac or "").upper()
    name = name or ""
    company = None
    if payload and len(payload) >= 4:
        try:
            company = int(payload[2:4] + payload[0:2], 16)   # little-endian company ID
        except ValueError:
            pass
    best = None
    for sg in sigs:
        hit = False
        if mac in sg.get("mac", ()) or mac[:8] in sg.get("oui", ()):
            hit = True
        elif company is not None and company in sg.get("company", ()):
            hit = True
        elif kind == "wifi" and (any(name.startswith(p) for p in sg.get("ssid_prefix", ()))
                                 or any(c in name for c in sg.get("ssid_contains", ()))):
            hit = True
        elif kind == "bt" and (any(name.startswith(p) for p in sg.get("name_prefix", ()))
                               or any(c in name for c in sg.get("name_contains", ()))):
            hit = True
        if hit and (best is None or (sg.get("conf") == "high" and best.get("conf") != "high")):
            best = sg
    return best

CONFIG_DIR = os.path.expanduser("~/.config/gravy")
CONFIG_PATH = os.path.join(CONFIG_DIR, "config.json")
DEFAULT_CONFIG = {
    "gps": "auto",            # auto | cap | usb | none
    "gps_port": "",           # force a port, e.g. /dev/ttyACM0
    "gps_baud": 0,            # 0 = try common speeds
    "log_dir": "~/wardrive",
    "biscuit_address": "",    # remembered after first connect
    "theme": "gravy",         # gravy | light | night | matrix | cyberpunk
    "lora": True,             # talk to meshtasticd for LoRa chat
    "mesh_host": "localhost", # where meshtasticd's API listens (port 4403)
    "mesh_channel": 0,        # Meshtastic channel index to chat on
    "lora_net": "meshcore",   # meshcore (also Squatch Mesh) | meshtastic
    "meshcore_port": 5000,    # meshcore-pi companion port
    "meshcore_channel": 0,    # 0 = Public
    "lora_terminus": True,    # no MeshCore radio here (cap off)? chat through Terminus's radio instead
    "lora_route": "auto",     # auto = own radio first, Terminus if none | terminus = always through Terminus (R in its chat)
    "terminus_url": "http://terminus:8095",   # Terminus's meshcore-hub, over Tailscale (MagicDNS)
    "wigle_api_name": "",     # from wigle.net/account (API Name, starts with AID)
    "wigle_api_token": "",
    "wdgwars_key": "",        # 64-character key from wdgwars.pl/profile
    "sound": True,            # sounds on/off (S)
    "master_volume": 70,      # 0-100, scales every sound
    "cycle_on": False,        # C: flip through screens by itself
    "cycle_seconds": 8,       # - / = change it while cycling
    "cycle_screens": [0, 7, 8, 10, 1, 2],   # Shift+C adds/removes the current screen
    "sounds": {},             # per category: {"wifi": {"voice": "Drop", "vol": 35}, ...} (V screen)
    "privacy_zones": [],      # [{"name": "Home", "lat": .., "lon": .., "radius_m": 300}]
    "ignore": [],             # MAC addresses of your own gear (no alerts, no follow checks)
    "follow_spots": 3,        # "following you?" when seen at this many places...
    "follow_km": 0.8,         # ...spread at least this far apart...
    "follow_minutes": 10,     # ...over at least this long
    "adsb": True,             # read aircraft from an RTL-SDR running readsb/dump1090
    "adsb_json": "",          # force the aircraft.json path (default: auto-find)
    "sdr_roles": {},          # {"<dongle serial>": "adsb|uat|ism|noaa|airband|aprs|sonde|spectrum|off"}
    "noaa_freq": 0,           # MHz; 0 = scan for the strongest weather station
    "airband": [["Guard (emergency)", 121.5], ["UNICOM", 122.8], ["UNICOM", 122.95],
                ["Air-to-air", 123.45], ["Multicom", 122.9]],
    "airband_squelch": 120,
}


def load_config():
    cfg = dict(DEFAULT_CONFIG)
    try:
        with open(CONFIG_PATH) as f:
            cfg.update(json.load(f))
    except (OSError, ValueError):
        pass
    return cfg


def save_config(cfg):
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        with open(CONFIG_PATH, "w") as f:
            json.dump(cfg, f, indent=2)
        os.chmod(CONFIG_PATH, 0o600)
    except OSError:
        pass


# ---------------------------------------------------------------- parsing
VALID_CH = set(range(1, 15)) | set(range(36, 65, 4)) | set(range(100, 145, 4)) | set(range(149, 178, 4))


def _rssi(s):
    v = int(s)
    if not -128 <= v <= 127:
        raise ValueError("rssi")
    return v


def _channel(s):
    v = int(s)
    if v not in VALID_CH:
        raise ValueError("channel")
    return v


def _sec(s):
    s = s.strip()
    if len(s) < 3 or not (s.startswith("[") and s.endswith("]")):
        raise ValueError("security")
    return s


def _sf(fields):
    """Pull an optional SF=XX hint out of trailing fields."""
    sf = 0
    rest = []
    for x in fields:
        if x.startswith("SF="):
            try:
                sf = int(x[3:], 16)
            except ValueError:
                pass
        else:
            rest.append(x)
    return sf, rest


def parse_line(line):
    """Turn one Biscuit text line into a dict, or None if it's malformed.

    Returned dict always has 'kind'."""
    line = line.strip("\r\n")
    if not line:
        return None
    t, _, rest = line.partition(":")
    try:
        if t == "DATA":
            sub, _, p = rest.partition(":")
            f = p.split(",")
            if sub == "AP" and len(f) == 5:
                return dict(kind="ap", ssid=f[0], mac=f[1].upper(), ch=_channel(f[2]),
                            rssi=_rssi(f[3]), sec=_sec(f[4]), node=None)
            if sub == "NODEAP" and len(f) == 6:
                return dict(kind="ap", ssid=f[0], mac=f[1].upper(), ch=_channel(f[2]),
                            rssi=_rssi(f[3]), sec=_sec(f[4]), node=f[5].upper())
            if sub == "BT" and len(f) >= 4:
                sf, extra = _sf(f[4:])
                payload = extra[0] if extra else ""
                return dict(kind="bt", name=f[0], mac=f[1].upper(), rssi=_rssi(f[2]),
                            type=f[3] or "BLE", payload=payload, sf=sf, node=None)
            if sub == "NODEBT" and len(f) >= 5:
                sf, _ = _sf(f[5:])
                return dict(kind="bt", name=f[0], mac=f[1].upper(), rssi=_rssi(f[2]),
                            type=f[3] or "BLE", payload="", sf=sf, node=f[4].upper())
            if sub == "FLOCK" and len(f) >= 5:
                return dict(kind="flock", mac=f[0].upper(), name=f[1], rssi=_rssi(f[2]),
                            serial=f[3], method=f[4], radio=(f[5] if len(f) > 5 else ""))
            if sub == "FLOCKSIG" and len(f) >= 5:
                return dict(kind="flocksig", mac=f[0].upper(), rssi=_rssi(f[1]),
                            ch=int(f[2]), method=f[3], profile=f[4])
            if sub == "PWN" and len(f) >= 4:
                return dict(kind="pwn", name=f[0], mac=f[1].upper(), ch=int(f[2] or 0),
                            rssi=_rssi(f[3]), identity=(f[4] if len(f) > 4 else ""),
                            pwnd=(f[5] if len(f) > 5 else ""))
            if sub == "PINE" and len(f) >= 4:
                return dict(kind="pine", ssid=f[0], mac=f[1].upper(), ch=int(f[2] or 0),
                            rssi=_rssi(f[3]), dtype=(f[4] if len(f) > 4 else ""))
            if sub == "STATS" and len(f) >= 7:
                return dict(kind="stats", beacons=int(f[0]), probes=int(f[1]),
                            deauths=int(f[2]), data=int(f[3]), eapol=int(f[4]))
            return dict(kind="other", text=line)
        if t == "STATUS":
            code, _, msg = rest.partition(":")
            return dict(kind="status", code=int(code), msg=msg)
        if t == "RSP":
            return dict(kind="rsp", text=rest)
        if t == "ERROR":
            return dict(kind="error", text=rest)
        if t == "TIME":
            return dict(kind="time", text=rest)
        if t == "OTA":
            sub, _, stage = rest.partition(":")
            return dict(kind="ota", text=stage if sub == "STATUS" else rest)
    except (ValueError, IndexError):
        return None
    return dict(kind="other", text=line)


def wifi_freq(ch):
    if ch == 14:
        return 2484
    if ch < 14:
        return 2407 + 5 * ch
    return 5000 + 5 * ch


# ---------------------------------------------------------------- GPS
@dataclass
class Fix:
    lat: float = 0.0
    lon: float = 0.0
    alt: float = 0.0
    hdop: float = 99.0
    sats: int = 0
    speed_kmh: float = 0.0
    valid: bool = False
    t: float = 0.0          # monotonic time of last good fix
    src: str = ""           # "" = this GPS; otherwise where the position came from


def _nmea_ok(s):
    if not s.startswith("$") or "*" not in s:
        return False
    body, _, cs = s[1:].partition("*")
    try:
        want = int(cs[:2], 16)
    except ValueError:
        return False
    c = 0
    for ch in body:
        c ^= ord(ch)
    return c == want


def _latlon(v, hemi):
    if not v:
        return None
    d = float(v)
    deg = int(d / 100)
    val = deg + (d - deg * 100) / 60
    return -val if hemi in ("S", "W") else val


class GPS(threading.Thread):
    """Reads NMEA from the Cap's GNSS (/dev/serial0) or a USB dongle."""

    CAP_PORTS = ["/dev/serial0", "/dev/ttyS0", "/dev/ttyAMA0"]
    BAUDS = [115200, 9600, 38400, 4800, 57600]

    def __init__(self, cfg):
        super().__init__(daemon=True)
        self.cfg = cfg
        self.fix = Fix()
        self.port = ""
        self.baud = 0
        self.state = "searching"
        self.sentences = 0
        self.lock = threading.Lock()
        self.stop_flag = False

    def candidates(self):
        mode = self.cfg.get("gps", "auto")
        if self.cfg.get("gps_port"):
            ports = [self.cfg["gps_port"]]
        else:
            lora = {p["port"] for p in usb_lora_ports(self.cfg)}     # don't poke LoRa boards
            usb = [p for p in sorted(glob.glob("/dev/ttyACM*")) + sorted(glob.glob("/dev/ttyUSB*"))
                   if p not in lora]
            cap = [p for p in self.CAP_PORTS if os.path.exists(p)][:1]
            ports = {"cap": cap, "usb": usb, "none": []}.get(mode, usb + cap)
        bauds = [self.cfg["gps_baud"]] if self.cfg.get("gps_baud") else self.BAUDS
        return ports, bauds

    def run(self):
        if self.cfg.get("gps") == "none":
            self.state = "off"
            return
        try:
            import serial  # pyserial
        except ImportError:
            self.state = "no pyserial"
            return
        while not self.stop_flag:
            ports, bauds = self.candidates()
            if not ports:
                self.state = "no GPS found"
                time.sleep(3)
                continue
            for port in ports:
                for baud in bauds:
                    if self.stop_flag:
                        return
                    self.state = "probing %s" % os.path.basename(port)
                    try:
                        with serial.Serial(port, baud, timeout=1) as ser:
                            if self._probe(ser):
                                self.port, self.baud = port, baud
                                self.state = "connected"
                                self._read(ser)
                    except (OSError, serial.SerialException):
                        pass
            self.port = ""
            self.state = "no GPS found"
            time.sleep(3)

    def _probe(self, ser):
        end = time.monotonic() + 2.5
        while time.monotonic() < end:
            raw = ser.readline()
            s = raw.decode("ascii", "ignore").strip()
            if _nmea_ok(s):
                self._nmea(s)
                return True
        return False

    def _read(self, ser):
        quiet = time.monotonic()
        while not self.stop_flag:
            raw = ser.readline()
            if not raw:
                if time.monotonic() - quiet > 5:
                    return  # unplugged or silent: go back to searching
                continue
            s = raw.decode("ascii", "ignore").strip()
            if _nmea_ok(s):
                quiet = time.monotonic()
                self._nmea(s)

    def _nmea(self, s):
        self.sentences += 1
        f = s.split("*")[0].split(",")
        typ = f[0][3:]
        with self.lock:
            try:
                if typ == "GGA" and len(f) >= 10:
                    q = int(f[6] or 0)
                    self.fix.sats = int(f[7] or 0)
                    self.fix.hdop = float(f[8] or 99)
                    self.fix.alt = float(f[9] or 0)
                    if q > 0:
                        lat, lon = _latlon(f[2], f[3]), _latlon(f[4], f[5])
                        if lat is not None and lon is not None:
                            self.fix.lat, self.fix.lon = lat, lon
                            self.fix.valid = True
                            self.fix.t = time.monotonic()
                    else:
                        self.fix.valid = False
                elif typ == "RMC" and len(f) >= 8:
                    if f[2] == "A":
                        lat, lon = _latlon(f[3], f[4]), _latlon(f[5], f[6])
                        if lat is not None and lon is not None:
                            self.fix.lat, self.fix.lon = lat, lon
                            self.fix.valid = True
                            self.fix.t = time.monotonic()
                        self.fix.speed_kmh = float(f[7] or 0) * 1.852
                    else:
                        self.fix.valid = False
            except ValueError:
                pass

    def snapshot(self):
        with self.lock:
            fx = Fix(**self.fix.__dict__)
        if fx.valid and time.monotonic() - fx.t > 5:
            fx.valid = False
        fb = getattr(self, "fallback", None)
        if not fx.valid and fb is not None and self.cfg.get("board_gps", True):
            try:
                pos = fb()          # a USB LoRa board's own GPS position, if it has one
            except Exception:  # noqa: BLE001
                pos = None
            if pos:
                lat, lon, alt, src = pos
                fx = Fix(lat=lat, lon=lon, alt=alt or 0.0, hdop=99.0, sats=0, valid=True,
                         t=time.monotonic(), src=src)
        return fx


def meters(a_lat, a_lon, b_lat, b_lon):
    r = 6371000.0
    p1, p2 = math.radians(a_lat), math.radians(b_lat)
    dp, dl = p2 - p1, math.radians(b_lon - a_lon)
    h = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(h)))


def bearing_deg(a_lat, a_lon, b_lat, b_lon):
    """Compass direction from a to b, 0 = north, 90 = east."""
    p1, p2 = math.radians(a_lat), math.radians(b_lat)
    dl = math.radians(b_lon - a_lon)
    y = math.sin(dl) * math.cos(p2)
    x = math.cos(p1) * math.sin(p2) - math.sin(p1) * math.cos(p2) * math.cos(dl)
    return (math.degrees(math.atan2(y, x)) + 360) % 360


COMPASS = ["N", "NE", "E", "SE", "S", "SW", "W", "NW"]
ARROWS = "↑↗→↘↓↙←↖"


def compass(deg):
    return COMPASS[int(((deg + 22.5) % 360) // 45)]


# ---------------------------------------------------------------- data store
@dataclass
class Seen:
    mac: str
    name: str
    rssi: int
    best: int
    first: float
    last: float
    ch: int = 0
    sec: str = ""
    type: str = ""
    node: str = ""
    hits: int = 1
    tag: str = ""
    spots: list = field(default_factory=list)   # [(lat, lon, t)] places it was seen
    following: bool = False
    log_lat: float = 999.0
    log_lon: float = 999.0
    log_rssi: int = -200


@dataclass
class Node:
    mac: str
    wifi: int = 0
    bt: int = 0
    last: float = 0.0
    seen_wifi: set = field(default_factory=set)
    seen_bt: set = field(default_factory=set)


class WigleLog:
    HEADER2 = ["MAC", "SSID", "AuthMode", "FirstSeen", "Channel", "Frequency", "RSSI",
               "CurrentLatitude", "CurrentLongitude", "AltitudeMeters", "AccuracyMeters",
               "RCOIs", "MfgrId", "Type"]

    def __init__(self, log_dir):
        self.dir = os.path.expanduser(log_dir)
        self.path = ""
        self.f = None
        self.w = None
        self.rows = 0
        self.flock_f = None

    def open(self):
        if self.f:
            return
        os.makedirs(self.dir, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        self.path = os.path.join(self.dir, "gravy-%s.wiglecsv" % stamp)
        self.f = open(self.path, "w", newline="")
        self.f.write("WigleWifi-1.6,appRelease=%s,model=%s,release=%s,"
                     "device=CardputerZero,display=Gravy,board=CM0,brand=M5Stack,"
                     "star=Sol,body=3,subBody=0\n" % (APP_VERSION, getattr(self, "model", "Biscuit Pro"),
                                                     APP_VERSION))
        self.w = csv.writer(self.f, lineterminator="\n")
        self.w.writerow(self.HEADER2)
        self.f.flush()
        self.flock_f = open(os.path.join(self.dir, "flock-%s.csv" % stamp), "w", newline="")
        self.flock_f.write("Time,MAC,Name,RSSI,Serial,Method,Radio,Latitude,Longitude\n")

    def close(self):
        for fh in (self.f, self.flock_f):
            if fh:
                try:
                    fh.close()
                except OSError:
                    pass
        self.f = self.w = self.flock_f = None

    @staticmethod
    def _now():
        return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    def write(self, rec, fx):
        if not self.w:
            return
        acc = round(fx.hdop * 5, 1)
        if rec["kind"] == "ap":
            self.w.writerow([rec["mac"], rec["ssid"], AUTH_MAP.get(rec["sec"], rec["sec"] + "[ESS]"),
                             self._now(), rec["ch"], wifi_freq(rec["ch"]), rec["rssi"],
                             "%.7f" % fx.lat, "%.7f" % fx.lon, "%.1f" % fx.alt, acc,
                             "", "", "WIFI"])
        else:
            le = rec["type"].upper() != "CLASSIC" and rec["type"].upper() != "BT"
            self.w.writerow([rec["mac"], rec["name"], "Misc [LE]" if le else "Misc [BT]",
                             self._now(), 0, "", rec["rssi"],
                             "%.7f" % fx.lat, "%.7f" % fx.lon, "%.1f" % fx.alt, acc,
                             "", "", "BLE" if le else "BT"])
        self.rows += 1
        if self.rows % 20 == 0:
            self.f.flush()

    def flock(self, rec, fx):
        if not self.flock_f:
            return
        self.flock_f.write("%s,%s,%s,%d,%s,%s,%s,%s,%s\n" % (
            self._now(), rec["mac"], rec["name"].replace(",", "_"), rec["rssi"], rec["serial"],
            rec["method"], rec["radio"], "%.7f" % fx.lat if fx.valid else "",
            "%.7f" % fx.lon if fx.valid else ""))
        self.flock_f.flush()


class Store:
    def __init__(self, cfg):
        self.cfg = cfg
        self.wifi = {}
        self.bt = {}
        self.flock = {}
        self.nodes = {}
        self.events = []          # (time, text) recent notable lines
        self.alert = ("", 0.0)
        self.alert_cat = ""
        self.log = WigleLog(cfg.get("log_dir", "~/wardrive"))
        self.no_fix_skipped = 0
        self.tags = set()
        self.fresh = []           # new devices for radar + sounds: (time, kind, mac, rssi, node)
        self.sigs = load_signatures()
        self.notable = {}         # mac -> dict(sig, kind, name, rssi, first, last, node)
        self.sensors = {}         # key -> Seen, for SDR-heard things like tire sensors
        self.lock = threading.Lock()

    def _fresh(self, kind, mac, rssi, node=""):
        self.fresh.append((time.time(), kind, mac, rssi, node or ""))
        del self.fresh[:-300]

    def note(self, text):
        self.events.append((time.time(), text))
        del self.events[:-30]

    def zone_at(self, fx):
        """Name of the privacy zone this fix is inside, or ''."""
        if not fx.valid:
            return ""
        for z in self.cfg.get("privacy_zones", []):
            try:
                if meters(z["lat"], z["lon"], fx.lat, fx.lon) <= float(z.get("radius_m", 300)):
                    return z.get("name") or "zone"
            except (KeyError, TypeError, ValueError):
                continue
        return ""

    def _track_follow(self, s, kind, fx, now):
        """Remember where a device was seen; flag it if it keeps turning up as we move."""
        if not fx.valid or s.following or s.mac in self.cfg.get("ignore", []):
            return
        if not s.spots or meters(s.spots[-1][0], s.spots[-1][1], fx.lat, fx.lon) > 300:
            s.spots.append((fx.lat, fx.lon, now))
            del s.spots[:-12]
        need = int(self.cfg.get("follow_spots", 3))
        if len(s.spots) < need:
            return
        span = s.spots[-1][2] - s.spots[0][2]
        far = max(meters(a[0], a[1], b[0], b[1]) for a in s.spots for b in s.spots)
        if span >= 60 * float(self.cfg.get("follow_minutes", 10)) and \
                far >= 1000 * float(self.cfg.get("follow_km", 0.8)):
            s.following = True
            label = {"wifi": "Mobile hotspot following?", "car": "Car following you?"}.get(kind, "Following you?")
            sig = dict(id="follow", label=label, cat="follow", conf="low")
            nm = s.name or s.mac[-8:]
            if s.tag:
                nm = s.tag + " " + nm
            self.notable["follow:" + s.mac] = dict(sig=sig, kind=kind, name=nm, rssi=s.rssi,
                                                   first=s.first, last=now, node=s.node, mac=s.mac,
                                                   spots=len(s.spots), km=far / 1000)
            self.alert = ("%s %s" % (label, nm[:18]), now)
            self.alert_cat = "follow"
            self.note("FOLLOW? %s seen %dx over %.1f km" % (nm[:16], len(s.spots), far / 1000))
            self._fresh("notable:follow", s.mac, s.rssi, s.node)

    def add_sensor(self, key, name, fx, now):
        """A tire-pressure sensor (or similar) heard by an SDR dongle; feeds follow detection."""
        with self.lock:
            s = self.sensors.get(key)
            if s is None:
                s = Seen(mac=key, name=name, rssi=0, best=0, first=now, last=now, type="car")
                self.sensors[key] = s
            s.last = now
            s.hits += 1
            self._track_follow(s, "car", fx, now)

    def _should_log(self, s, rec, fx):
        if not fx.valid or self.zone_at(fx):
            return False
        if s.log_lat > 900:
            return True
        if rec["rssi"] > s.log_rssi + 3:
            return True
        return meters(s.log_lat, s.log_lon, fx.lat, fx.lon) > 25

    def add(self, rec, fx):
        now = time.time()
        with self.lock:
            k = rec["kind"]
            if k in ("ap", "bt"):
                table = self.wifi if k == "ap" else self.bt
                name = rec["ssid"] if k == "ap" else rec["name"]
                s = table.get(rec["mac"])
                if s is None:
                    s = Seen(mac=rec["mac"], name=name, rssi=rec["rssi"], best=rec["rssi"],
                             first=now, last=now, ch=rec.get("ch", 0), sec=rec.get("sec", ""),
                             type=rec.get("type", ""), node=rec["node"] or "")
                    table[rec["mac"]] = s
                    kk = "wifi" if k == "ap" else "bt"
                    sig = classify(self.sigs, kk, rec["mac"], name, rec.get("payload", ""))
                    if sig and rec["mac"] in self.cfg.get("ignore", []):
                        s.tag = sig["label"]
                        sig = None
                    if sig:
                        s.tag = sig["label"]
                        self.notable[rec["mac"]] = dict(sig=sig, kind=kk, name=name, rssi=rec["rssi"],
                                                        first=now, last=now, node=rec["node"] or "",
                                                        mac=rec["mac"])
                        conf = "" if sig.get("conf") == "high" else "?"
                        self.alert = ("%s%s %d dBm" % (sig["label"], conf, rec["rssi"]), now)
                        self.alert_cat = sig["cat"]
                        self.note("%s %s %d" % (sig["label"], rec["mac"][-8:], rec["rssi"]))
                        self._fresh("notable:" + sig["cat"], rec["mac"], rec["rssi"], rec["node"])
                    else:
                        self._fresh(kk, rec["mac"], rec["rssi"], rec["node"])
                else:
                    s.rssi = rec["rssi"]
                    s.best = max(s.best, rec["rssi"])
                    s.last = now
                    s.hits += 1
                    nb = self.notable.get(rec["mac"])
                    if nb:
                        nb["rssi"], nb["last"] = rec["rssi"], now
                    if name and not s.name:
                        s.name = name
                    if rec["node"] is None:
                        s.node = ""      # the Pro itself heard it too
                if rec["node"]:
                    n = self.nodes.setdefault(rec["node"], Node(mac=rec["node"]))
                    n.last = now
                    (n.seen_wifi if k == "ap" else n.seen_bt).add(rec["mac"])
                    n.wifi, n.bt = len(n.seen_wifi), len(n.seen_bt)
                self._track_follow(s, "wifi" if k == "ap" else "bt", fx, now)
                fo = self.notable.get("follow:" + rec["mac"])
                if fo:
                    fo["rssi"], fo["last"] = rec["rssi"], now
                if self._should_log(s, rec, fx):
                    self.log.write(rec, fx)
                    s.log_lat, s.log_lon, s.log_rssi = fx.lat, fx.lon, rec["rssi"]
                elif not fx.valid and s.hits == 1:
                    self.no_fix_skipped += 1
            elif k == "flock":
                new = rec["mac"] not in self.flock
                self.flock[rec["mac"]] = (rec, now)
                if new:
                    self._fresh("flock", rec["mac"], rec["rssi"])
                    strong = rec["method"] in FLOCK_STRONG
                    self.alert = ("FLOCK %s %s" % ("HIT" if strong else "suspect", rec["method"]), now)
                    self.alert_cat = "flock"
                    self.note("Flock %s %s %d" % (rec["method"], rec["mac"][-8:], rec["rssi"]))
                    if not self.zone_at(fx):
                        self.log.flock(rec, fx)
            elif k in ("pwn", "pine"):
                if k == "pwn":
                    sig = dict(id="pwnagotchi", label="Pwnagotchi", cat="tool", conf="high")
                    name = rec["name"] + (" (%s pwnd)" % rec["pwnd"] if rec["pwnd"] else "")
                else:
                    sig = dict(id="pineapple", label="WiFi Pineapple", cat="tool", conf="high")
                    name = (rec["ssid"] or "hidden") + (" [%s]" % rec["dtype"] if rec["dtype"] else "")
                nb = self.notable.get(rec["mac"])
                if nb:
                    nb["rssi"], nb["last"], nb["name"] = rec["rssi"], now, name
                else:
                    self.notable[rec["mac"]] = dict(sig=sig, kind="wifi", name=name, rssi=rec["rssi"],
                                                    first=now, last=now, node="", mac=rec["mac"])
                    self.alert = ("%s %s" % (sig["label"], name[:24]), now)
                    self.alert_cat = "tool"
                    self.note("%s %s %d" % (sig["label"], name[:20], rec["rssi"]))
                    self._fresh("notable:tool", rec["mac"], rec["rssi"])
            elif k == "flocksig":
                if rec["mac"] not in self.flock:
                    self.note("FlockSig %s %s ch%d" % (rec["method"], rec["mac"][-8:], rec["ch"]))



# ---------------------------------------------------------------- Biscuit BLE
class Biscuit:
    """BLE link to the Biscuit Pro using bleak."""

    def __init__(self, cfg, store, gps):
        self.cfg = cfg
        self.store = store
        self.gps = gps
        self.client = None
        self.state = "idle"            # idle | scanning | connecting | connected | stopped
        self.gave_up = False            # stopped looking: no Biscuit within biscuit_search_secs
        self.retry = False              # set by Settings > Look for Biscuit to look again
        self.dev_status = None          # last STATUS code
        self.status_json = {}
        self.settings_json = None
        self.fw = ""
        self.sw = ""
        self.serial = ""
        self.model = ""
        self.fast_poll = False          # poll status every 5 s while the health page is open
        self.status_t = 0.0
        self.ota_stages = []            # [(time, stage)] during a firmware update
        self.ota_active = False
        self.running_cmd = ""           # command we last started
        self.want_cmd = ""              # what should be running (for reconnect)
        self.buf = ""
        self.stop_flag = False
        self.last_msg = ""
        self.link_log = []              # [(time, text)] connects and drops
        self.connects = 0
        self.drops = 0
        self.fails_in_row = 0           # failed or very short connections in a row
        self.serial_addr = ""

    async def _write(self, text):
        if not self.client or not self.client.is_connected:
            return False
        try:
            await self.client.write_gatt_char(CMD_UUID, (text + "\n").encode(), response=True)
            return True
        except Exception as e:  # noqa: BLE001
            self.last_msg = "write failed: %s" % e
            return False

    async def command(self, cmd):
        return await self._write("CMD:%s%s" % (cmd, "" if ":" in cmd else ":"))

    async def start(self, cmd):
        self.want_cmd = cmd
        if self.running_cmd:
            await self.command("stopscan")
            await asyncio.sleep(0.4)
        if await self.command(cmd):
            self.running_cmd = cmd
            if cmd in WARDRIVE_CMDS:
                self.store.log.open()

    async def stop(self):
        self.want_cmd = ""
        await self.command("stopscan")
        self.running_cmd = ""
        self.store.log.close()

    def _on_notify(self, _handle, data):
        self.buf += bytes(data).decode("utf-8", "replace")
        while "\n" in self.buf:
            line, self.buf = self.buf.split("\n", 1)
            self.handle_line(line)

    def handle_line(self, line):
        rec = parse_line(line)
        if rec is None:
            return
        k = rec["kind"]
        if k in ("ap", "bt", "flock", "flocksig", "pwn", "pine"):
            self.store.add(rec, self.gps.snapshot())
        elif k == "status":
            self.dev_status = rec["code"]
            self.last_msg = rec["msg"]
            if rec["code"] == 1 and not self.want_cmd:
                self.running_cmd = ""
        elif k == "time":
            if rec["text"].startswith("REQUEST"):
                asyncio.ensure_future(self._time_sync())
        elif k == "ota":
            self.ota_stages.append((time.time(), rec["text"]))
            del self.ota_stages[:-20]
            low = rec["text"].lower()
            if "success" in low or "complete" in low or "error" in low or "cancel" in low:
                if "success" in low or "complete" in low:
                    self.last_msg = "Firmware update finished"
        elif k in ("rsp", "error"):
            self.last_msg = ("ERR " if k == "error" else "") + rec["text"]
            if k == "error" or ":ERROR" in rec["text"]:
                with self.store.lock:
                    self.store.note(self.last_msg[:40])

    async def _time_sync(self):
        stamp = datetime.now().astimezone().isoformat(timespec="seconds")
        await self._write("TIME:SYNC:%s" % stamp)

    async def _read_text(self, uuid):
        try:
            return bytes(await self.client.read_gatt_char(uuid)).decode("utf-8", "replace").strip("\x00 \r\n")
        except Exception:  # noqa: BLE001
            return ""

    async def poll_status(self):
        txt = await self._read_text(STATUS_UUID)
        try:
            self.status_json = json.loads(txt) if txt else {}
            self.status_t = time.time()
        except ValueError:
            pass
        r = self.status_json.get("lastOtaResult")
        if self.ota_active and r in ("success", "error", "cancelled"):
            self.ota_active = False

    async def ota_start(self, ssid, password, channel="prod", force=False):
        """Ask the Biscuit to download and install its latest firmware over Wi-Fi."""
        import base64
        await self.poll_status()
        proto = self.status_json.get("otaProtocol")
        b64 = lambda x: base64.b64encode(x.encode()).decode()
        if proto == 3:
            cmd = "ota:start3,%s,%s,%s,%s" % (b64(ssid), b64(password), channel,
                                              "force" if force else "normal")
        elif proto == 2:
            cmd = "ota:start2,%s,%s,%s" % (b64(ssid), b64(password), channel)
        else:
            if "," in ssid or "," in password:
                self.last_msg = "Wi-Fi name/password has a comma - update with the phone app"
                return
            cmd = "ota:start,%s,%s%s" % (ssid, password, ",beta" if channel == "beta" else "")
        if self.running_cmd:
            await self.stop()
            await asyncio.sleep(0.4)
        self.ota_stages = [(time.time(), "requested (%s)" % channel)]
        self.ota_active = True
        await self._write("CMD:" + cmd)

    async def ota_cancel(self):
        await self._write("CMD:ota:cancel:")

    async def read_settings(self):
        txt = await self._read_text(SETTINGS_UUID)
        try:
            self.settings_json = json.loads(txt) if txt else {}
        except ValueError:
            self.settings_json = {"raw": txt[:200]}

    def _link_event(self, text):
        """Remember connect / drop history (shown on the Pro screen) and log it with a time."""
        self.link_log.append((time.time(), text))
        del self.link_log[:-12]
        try:
            sys.stderr.write("[%s] biscuit: %s\n" % (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), text))
            sys.stderr.flush()
        except Exception:  # noqa: BLE001
            pass

    @staticmethod
    def _reset_bluez():
        """If the link to Linux's Bluetooth service broke, start a fresh one next time."""
        try:
            from bleak.backends.bluezdbus import manager as _m
            inst = getattr(_m, "_global_instances", None)
            if inst is not None:
                inst.clear()
        except Exception:  # noqa: BLE001
            pass

    async def _find(self, BleakScanner):
        addr = self.cfg.get("biscuit_address")
        if addr:
            dev = await BleakScanner.find_device_by_address(addr, timeout=6)
            if dev is not None:
                return dev
        return await BleakScanner.find_device_by_filter(
            lambda d, ad: SERVICE_UUID in [u.lower() for u in (ad.service_uuids or [])], timeout=10)

    async def run(self):
        try:
            from bleak import BleakClient, BleakScanner
        except ImportError:
            self.last_msg = "bleak is missing - run install.sh again"
            return
        delay = 2.0
        scan_errors = 0
        misses = 0
        search_since = time.monotonic()

        def out_of_time():
            """Stop looking once the search has run longer than biscuit_search_secs (0 = never)."""
            try:
                limit = int(self.cfg.get("biscuit_search_secs", 60) or 0)
            except (TypeError, ValueError):
                limit = 60
            if limit and time.monotonic() - search_since >= limit:
                self.gave_up = True
                self.state = "stopped"
                self.last_msg = "No Biscuit found in %ds - stopped looking" % limit
                self._link_event("stopped looking (no Biscuit in %ds)" % limit)
                return True
            return False

        while not self.stop_flag:
            if not self.cfg.get("biscuit_on", True):     # LoRa-only use: no Bluetooth searching at all
                self.state = "off"
                self.last_msg = "Biscuit search is off (Settings)"
                self.gave_up = self.retry = False
                search_since = time.monotonic()           # turning it back on gets a fresh search
                await asyncio.sleep(1)
                continue
            if self.gave_up:                              # waiting for Settings > Look for Biscuit
                self.state = "stopped"
                if not self.retry:
                    await asyncio.sleep(0.5)
                    continue
                self.gave_up = self.retry = False
                misses = scan_errors = 0
                search_since = time.monotonic()
                self._link_event("looking for the Biscuit again")
            self.state = "scanning"
            try:
                dev = await self._find(BleakScanner)
                scan_errors = 0
            except Exception as e:  # noqa: BLE001
                scan_errors += 1
                self.last_msg = "BT scan: %s" % str(e)[:40]
                if scan_errors in (1, 5):
                    self._link_event("scan failed: %s" % str(e)[:60])
                if scan_errors >= 3:
                    self._reset_bluez()
                if out_of_time():
                    continue
                await asyncio.sleep(min(15, 2 * scan_errors))
                continue
            if dev is None:
                if out_of_time():
                    continue
                misses += 1
                # searching keeps the radio busy and costs battery: ease off when it isn't around
                wait = 30 if self.cfg.get("saver") else (2 if misses < 4 else 10)
                self.last_msg = "No Biscuit found - is it on? (next look in %ds)" % wait
                for _ in range(wait * 2):
                    if self.stop_flag or not self.cfg.get("biscuit_on", True):
                        break
                    await asyncio.sleep(0.5)
                continue
            misses = 0
            self.state = "connecting"
            gone = asyncio.Event()
            up_at = None
            why = ""
            try:
                async with BleakClient(dev, disconnected_callback=lambda _c: gone.set(),
                                       timeout=20) as client:
                    self.client = client
                    up_at = time.monotonic()
                    self.state = "connected"
                    self.connects += 1
                    self._link_event("connected to %s %s" % (dev.name or "Biscuit", dev.address))
                    # listen first, so nothing the Biscuit says right away is missed
                    await client.start_notify(RSP_UUID, self._on_notify)
                    if self.cfg.get("biscuit_address") != dev.address:
                        self.cfg["biscuit_address"] = dev.address
                        save_config(self.cfg)
                    if not self.model or self.serial_addr != dev.address:
                        self.model = await self._read_text(MODEL_UUID)
                        self.fw = await self._read_text(FW_UUID)
                        self.sw = await self._read_text(SW_UUID)
                        self.serial = await self._read_text(SERIAL_UUID)
                        self.serial_addr = dev.address
                    await self.poll_status()
                    await self.read_settings()
                    if self.want_cmd:           # resume after a drop
                        self.running_cmd = ""
                        await self.start(self.want_cmd)
                    t_status = time.monotonic()
                    while not gone.is_set() and not self.stop_flag and self.cfg.get("biscuit_on", True):
                        await asyncio.sleep(0.25)
                        if time.monotonic() - t_status > (5 if self.fast_poll or self.ota_active else 20):
                            t_status = time.monotonic()
                            await self.poll_status()
                    turned_off = not self.cfg.get("biscuit_on", True)
                    if (self.stop_flag or turned_off) and client.is_connected and self.running_cmd:
                        await self.command("stopscan")
                        await asyncio.sleep(0.3)
                    if turned_off:
                        self.running_cmd = ""
                        self.want_cmd = ""
                    why = "link lost" if gone.is_set() else ""
            except Exception as e:  # noqa: BLE001
                why = "%s: %s" % (type(e).__name__, str(e)[:50])
                self.last_msg = "link: %s" % str(e)[:40]
                if isinstance(e, (BrokenPipeError, ConnectionResetError, EOFError)):
                    self._reset_bluez()
            self.client = None
            self.state = "idle"
            self.status_json = {}
            if self.stop_flag:
                break
            if not self.cfg.get("biscuit_on", True):
                self._link_event("disconnected (Biscuit search turned off)")
                continue
            lasted = time.monotonic() - up_at if up_at else 0
            if up_at:
                search_since = time.monotonic()           # a dropped link gets a fresh search to reconnect
            self.fails_in_row = 0 if lasted > 60 else self.fails_in_row + 1
            if up_at:
                self.drops += 1
                self._link_event("dropped after %ds (%s)" % (lasted, why or "unknown"))
            else:
                self._link_event("couldn't connect (%s)" % (why or "unknown"))
            # retry quickly a few times (a drop is usually brief), then back off if it keeps flapping
            delay = 2.0 if lasted > 60 or self.fails_in_row <= 3 else min(20.0, delay * 2)
            self.last_msg = "reconnecting in %ds" % delay
            for _ in range(int(delay * 4)):
                if self.stop_flag or not self.cfg.get("biscuit_on", True):
                    break
                await asyncio.sleep(0.25)


# ---------------------------------------------------------------- emoji
# The same 272 emoji as Squatch Mesh (its emoji picker set, in the same order, and its
# "popular first" list), drawn here from the Noto Color Emoji font
# (fonts-noto-color-emoji, SIL Open Font License) rather than Squatch's bitmaps.
# Any other emoji the font has is drawn too; ones it lacks show as a box.
EMOJI_FONT = "/usr/share/fonts/truetype/noto/NotoColorEmoji.ttf"
EMOJI_CP = (
    0x231A, 0x2600, 0x2601, 0x2614, 0x2615, 0x261D, 0x26A0, 0x26A1, 0x26BD, 0x2705,
    0x270A, 0x270B, 0x270C, 0x2714, 0x2716, 0x2728, 0x2744, 0x274C, 0x2753, 0x2754,
    0x2755, 0x2757, 0x2763, 0x2764, 0x2795, 0x2796, 0x2797, 0x2B50, 0x2B55, 0x1F1F1,
    0x1F308, 0x1F30A, 0x1F310, 0x1F319, 0x1F31B, 0x1F31E, 0x1F31F, 0x1F320, 0x1F331, 0x1F333,
    0x1F334, 0x1F337, 0x1F338, 0x1F339, 0x1F33A, 0x1F33B, 0x1F33F, 0x1F340, 0x1F341, 0x1F342,
    0x1F355, 0x1F37A, 0x1F37B, 0x1F381, 0x1F382, 0x1F388, 0x1F389, 0x1F38A, 0x1F3AF, 0x1F3C6,
    0x1F3C8, 0x1F3E0, 0x1F3F3, 0x1F40C, 0x1F414, 0x1F417, 0x1F41D, 0x1F41E, 0x1F426, 0x1F427,
    0x1F428, 0x1F42D, 0x1F42E, 0x1F42F, 0x1F430, 0x1F431, 0x1F434, 0x1F435, 0x1F436, 0x1F437,
    0x1F438, 0x1F439, 0x1F43A, 0x1F43B, 0x1F43D, 0x1F446, 0x1F447, 0x1F448, 0x1F449, 0x1F44A,
    0x1F44B, 0x1F44C, 0x1F44D, 0x1F44E, 0x1F44F, 0x1F450, 0x1F451, 0x1F47B, 0x1F47D, 0x1F47E,
    0x1F47F, 0x1F480, 0x1F490, 0x1F493, 0x1F494, 0x1F495, 0x1F496, 0x1F497, 0x1F498, 0x1F499,
    0x1F49A, 0x1F49B, 0x1F49C, 0x1F49D, 0x1F49E, 0x1F49F, 0x1F4A1, 0x1F4A2, 0x1F4A3, 0x1F4A4,
    0x1F4A5, 0x1F4A6, 0x1F4A7, 0x1F4A8, 0x1F4A9, 0x1F4AA, 0x1F4AB, 0x1F4AC, 0x1F4AD, 0x1F4AF,
    0x1F4BB, 0x1F4C5, 0x1F4CC, 0x1F4CD, 0x1F4E1, 0x1F4E7, 0x1F4F1, 0x1F4F7, 0x1F50B, 0x1F50C,
    0x1F511, 0x1F512, 0x1F513, 0x1F514, 0x1F515, 0x1F517, 0x1F519, 0x1F51A, 0x1F51C, 0x1F525,
    0x1F590, 0x1F595, 0x1F596, 0x1F5A4, 0x1F5FF, 0x1F600, 0x1F601, 0x1F602, 0x1F603, 0x1F604,
    0x1F605, 0x1F606, 0x1F607, 0x1F608, 0x1F609, 0x1F60A, 0x1F60B, 0x1F60C, 0x1F60D, 0x1F60E,
    0x1F60F, 0x1F610, 0x1F611, 0x1F612, 0x1F613, 0x1F614, 0x1F615, 0x1F616, 0x1F617, 0x1F618,
    0x1F619, 0x1F61A, 0x1F61B, 0x1F61C, 0x1F61D, 0x1F61E, 0x1F61F, 0x1F620, 0x1F621, 0x1F622,
    0x1F623, 0x1F624, 0x1F625, 0x1F626, 0x1F627, 0x1F628, 0x1F629, 0x1F62A, 0x1F62B, 0x1F62C,
    0x1F62D, 0x1F62E, 0x1F62F, 0x1F630, 0x1F631, 0x1F632, 0x1F633, 0x1F634, 0x1F635, 0x1F636,
    0x1F637, 0x1F641, 0x1F642, 0x1F643, 0x1F644, 0x1F648, 0x1F649, 0x1F64A, 0x1F64C, 0x1F64F,
    0x1F680, 0x1F697, 0x1F6AB, 0x1F90D, 0x1F90E, 0x1F910, 0x1F911, 0x1F912, 0x1F913, 0x1F914,
    0x1F915, 0x1F916, 0x1F917, 0x1F918, 0x1F919, 0x1F91A, 0x1F91B, 0x1F91C, 0x1F91D, 0x1F91E,
    0x1F91F, 0x1F920, 0x1F921, 0x1F922, 0x1F923, 0x1F924, 0x1F925, 0x1F927, 0x1F928, 0x1F929,
    0x1F92A, 0x1F92B, 0x1F92C, 0x1F92D, 0x1F92E, 0x1F92F, 0x1F932, 0x1F970, 0x1F971, 0x1F973,
    0x1F974, 0x1F975, 0x1F976, 0x1F97A, 0x1F981, 0x1F984, 0x1F985, 0x1F986, 0x1F989, 0x1F98B,
    0x1F9D0, 0x1F9E1,
)
EMOJI_POPULAR = (
    0x1F44D, 0x2764, 0x1F602, 0x1F60A, 0x1F64F, 0x1F525, 0x1F440, 0x2705, 0x1F62D, 0x1F605,
    0x1F389, 0x1F44B, 0x1F4AF, 0x1F923, 0x1F601, 0x1F642, 0x1F60E, 0x1F914, 0x1F622, 0x1F621,
    0x1F44C, 0x1F64C, 0x1F4AA, 0x270C, 0x1F4CD, 0x1F697, 0x26A1, 0x1F4E1, 0x1F60D, 0x1F618,
    0x1F643, 0x1F644, 0x1F631, 0x1F634, 0x1F92F, 0x1F44E, 0x274C, 0x2753, 0x26A0, 0x1F680,
)
EMOJI_SET = frozenset(EMOJI_CP)
EMOJI_SKIP = frozenset([0xFE0E, 0xFE0F, 0x200D, 0x20E3] + list(range(0x1F3FB, 0x1F400)))   # joiners, variation, skin tones


def is_emoji(ch):
    cp = ord(ch)
    return cp in EMOJI_SET or cp >= 0x1F000 or cp in EMOJI_SKIP


class Emoji:
    """Colour emoji images for PIL text, cached per (codepoint, size)."""
    font = None
    failed = False
    cache = {}

    @classmethod
    def img(cls, cp, px):
        k = (cp, px)
        if k in cls.cache:
            return cls.cache[k]
        im = None
        if cls.font is None and not cls.failed:
            try:
                cls.font = ImageFont.truetype(EMOJI_FONT, 109)      # the font's one bitmap size
            except OSError:
                cls.failed = True
        if cls.font is not None:
            try:
                big = Image.new("RGBA", (160, 160), (0, 0, 0, 0))
                ImageDraw.Draw(big).text((10, 10), chr(cp), font=cls.font, embedded_color=True)
                box = big.getbbox()
                if box:                                            # empty = the font lacks it
                    big = big.crop(box)
                    s = px / max(big.size)
                    im = big.resize((max(1, round(big.width * s)), max(1, round(big.height * s))), Image.LANCZOS)
            except Exception:  # noqa: BLE001
                im = None
        if len(cls.cache) > 600:
            cls.cache.clear()
        cls.cache[k] = im
        return im


def emoji_runs(s):
    """Split text into ('t', text) and ('e', codepoint) pieces. Joiners and skin tones vanish."""
    out, cur = [], ""
    for ch in s:
        cp = ord(ch)
        if cp in EMOJI_SKIP:
            continue
        if is_emoji(ch):
            if cur:
                out.append(("t", cur))
                cur = ""
            out.append(("e", cp))
        else:
            cur += ch
    if cur:
        out.append(("t", cur))
    return out


def has_emoji(s):
    return any(ord(ch) >= 0x2600 and is_emoji(ch) for ch in s)


# ---------------------------------------------------------------- LoRa (MeshCore + Meshtastic)
NETS = {"meshcore": "MeshCore", "meshtastic": "Meshtastic"}
LORA_HELPER = "/usr/local/sbin/gravy-lora"


def lora_log(text):
    """LoRa events worth keeping (DMs, new contacts) go to gravy.log with a time."""
    try:
        sys.stderr.write("[%s] lora: %s\n" % (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), text))
        sys.stderr.flush()
    except Exception:  # noqa: BLE001
        pass


def in_thread(m, peer):
    """Is message m part of the public chat (peer None) or of the DM thread with peer?"""
    if peer is None:
        return not (m.get("dm") and m.get("peer"))       # old DMs without a sender stay in public
    return bool(m.get("dm")) and m.get("peer") == peer


def merge_contacts(known, msgs, net, seen):
    """Contacts the radio knows plus anyone we've swapped DMs with, newest first, with unread counts."""
    out = {c["key"]: dict(c, unread=0, last_msg=0) for c in known}
    for m in msgs:
        if m.get("net") != net or not m.get("dm") or not m.get("peer"):
            continue
        c = out.setdefault(m["peer"], dict(key=m["peer"], name=m.get("peer_name") or m.get("who") or "?",
                                           last=0, unread=0, last_msg=0))
        if not m.get("me") and m.get("who") and c["name"] in ("?", m["peer"][:6], m["peer"][-4:]):
            c["name"] = m["who"]
        c["last_msg"] = max(c["last_msg"], m["t"])
        if not m.get("me") and m["t"] > seen.get((net, m["peer"]), 0):
            c["unread"] += 1
    return sorted(out.values(), key=lambda c: (-c["unread"], -max(c["last_msg"], c["last"] or 0),
                                                c["name"].lower()))


class Mesh(threading.Thread):
    """LoRa chat on MeshCore (also Squatch Mesh devices) or Meshtastic.

    The cap's single radio runs one network at a time:
      MeshCore   -> meshcore-pi, reached with the meshcore library on 127.0.0.1:5000
      Meshtastic -> meshtasticd, reached with the meshtastic library on port 4403
    Switching asks /usr/local/sbin/gravy-lora (allowed via sudoers) to swap services."""

    label = "cap"

    def __init__(self, cfg, hub=None):
        super().__init__(daemon=True)
        self.cfg = cfg
        self.hub = hub
        self.net = cfg.get("lora_net", "meshcore")
        if self.net not in NETS:
            self.net = "meshcore"
        self.state = "off"
        self.err = ""
        self.iface = None
        self.mc = None
        self.my_id = ""
        self.my_name = ""
        self.chan_name = ""
        self.nodes_heard = 0
        self.msgs = []               # dicts: t, net, who, text, me, dm, snr, ok
        self.unread = 0
        self.alert = ("", 0.0)
        self.outbox = queue.Queue()
        self.lost = False
        self.switching = False
        self.stop_flag = False
        self.lock = threading.Lock()
        self.hist_path = os.path.join(CONFIG_DIR, "chat.jsonl")
        if hub is None:
            self._load_history()

    # ---- history
    def _load_history(self):
        try:
            with open(self.hist_path) as f:
                for ln in f.readlines()[-400:]:
                    try:
                        m = json.loads(ln)
                        m.setdefault("net", "meshtastic")
                        self.msgs.append(m)
                    except ValueError:
                        pass
        except OSError:
            pass

    def _save(self, m):
        try:
            os.makedirs(CONFIG_DIR, exist_ok=True)
            with open(self.hist_path, "a") as f:
                f.write(json.dumps(m) + "\n")
        except OSError:
            pass

    def _add(self, m):
        if self.hub is not None:
            return self.hub._add(m, self)
        m.setdefault("net", self.net)
        with self.lock:
            self.msgs.append(m)
            del self.msgs[:-400]
        self._save(m)

    def _incoming(self, who, text, dm=False, snr=None, peer=None):
        if dm:
            lora_log("%s DM from %s (%s): %d chars" % (NETS.get(self.net, self.net), who, peer or "?", len(text)))
        if self.hub is not None:
            return self.hub._incoming(self, who, text, dm, snr, peer)
        self._add(dict(t=time.time(), who=who, text=text, me=False, dm=dm, snr=snr, ok=None, peer=peer))
        self.unread += 1
        self.alert = ("%s from %s" % ("DM" if dm else NETS[self.net], who), time.time())

    def visible(self, peer=None):
        with self.lock:
            return [m for m in self.msgs if m.get("net") == self.net and in_thread(m, peer)]

    def send(self, text, peer=None, peer_name=None):
        text = text.strip()[:150 if self.net == "meshcore" else 200]
        if not text:
            return
        m = dict(t=time.time(), who=self.my_name or "me", text=text, me=True, dm=bool(peer),
                 snr=None, ok=None, peer=peer, peer_name=peer_name)
        self._add(m)
        self.outbox.put(m)

    def list_contacts(self):
        """People this radio knows on its network: [dict(key, name, last)]."""
        out = []
        try:
            if self.net == "meshtastic" and self.iface is not None:
                for nid, n in list((self.iface.nodes or {}).items()):
                    u = n.get("user", {}) or {}
                    key = u.get("id") or nid
                    if not key or key == self.my_id:
                        continue
                    p = n.get("position", {}) or {}
                    lat = p.get("latitude", (p.get("latitudeI") or 0) / 1e7)
                    lon = p.get("longitude", (p.get("longitudeI") or 0) / 1e7)
                    out.append(dict(key=key, name=u.get("longName") or u.get("shortName") or key[-4:],
                                    last=n.get("lastHeard") or 0, lat=lat or None, lon=lon or None,
                                    alt=p.get("altitude"), pos_t=p.get("time") or 0, hops=n.get("hopsAway"),
                                    snr=n.get("snr")))
            elif self.net == "meshcore" and getattr(self, "mc", None) is not None:
                for pk, c in list((getattr(self.mc, "contacts", {}) or {}).items()):
                    if c.get("type", 1) not in (1, 0):        # 1 = a person; skip repeaters and rooms
                        continue
                    key = c.get("public_key") or pk
                    lat, lon = c.get("adv_lat") or 0.0, c.get("adv_lon") or 0.0
                    out.append(dict(key=key, name=c.get("adv_name") or key[:6],
                                    last=c.get("last_advert") or c.get("lastmod") or 0,
                                    lat=lat or None, lon=lon or None, alt=None,
                                    pos_t=c.get("last_advert") or 0, hops=c.get("out_path_len")))
        except Exception:  # noqa: BLE001
            pass
        return out

    def contacts(self):
        return merge_contacts(self.list_contacts(), self.msgs, self.net, getattr(self, "dm_seen", {}))

    def own_position(self):
        """This radio's own GPS position, if it reports one: (lat, lon, alt) or None."""
        try:
            if self.net == "meshtastic" and self.iface is not None:
                p = (self.iface.getMyNodeInfo() or {}).get("position", {}) or {}
                lat = p.get("latitude", (p.get("latitudeI") or 0) / 1e7)
                lon = p.get("longitude", (p.get("longitudeI") or 0) / 1e7)
                if lat and lon:
                    return lat, lon, p.get("altitude")
            elif self.net == "meshcore" and getattr(self, "mc", None) is not None:
                si = getattr(self.mc, "self_info", {}) or {}
                lat, lon = si.get("adv_lat") or 0.0, si.get("adv_lon") or 0.0
                if lat and lon:
                    return lat, lon, None
        except Exception:  # noqa: BLE001
            pass
        return None

    def node_count(self):
        if self.net == "meshtastic":
            try:
                return len(self.iface.nodes or {}) if self.iface else 0
            except Exception:  # noqa: BLE001
                return 0
        return self.nodes_heard

    # ---- switching networks
    def switch(self, net=None):
        if self.switching:
            return
        net = net or ("meshtastic" if self.net == "meshcore" else "meshcore")
        self.switching = True
        self.net = net
        self.cfg["lora_net"] = net
        save_config(self.cfg)
        self.lost = True                # drop the current link
        self.state = "switching"

        def worker():
            try:
                import subprocess
                r = subprocess.run(["sudo", "-n", LORA_HELPER, net], capture_output=True,
                                   text=True, timeout=60)
                if r.returncode != 0:
                    self.err = (r.stderr or r.stdout or "switch failed").strip()[-60:]
            except Exception as e:  # noqa: BLE001
                self.err = str(e)[:60]
            time.sleep(3)
            self.switching = False
        threading.Thread(target=worker, daemon=True).start()

    # ---- Meshtastic
    def _on_text(self, packet, interface):
        if self.net != "meshtastic" or interface is not self.iface:
            return              # another radio's packet (each radio has its own interface)
        try:
            frm = packet.get("fromId") or "!%08x" % packet.get("from", 0)
            if frm == self.my_id:
                return
            to = packet.get("toId")
            dm = bool(to) and to == self.my_id
            if not dm and packet.get("channel", 0) != self.cfg.get("mesh_channel", 0):
                return
            text = packet.get("decoded", {}).get("text", "")
            user = (interface.nodes or {}).get(frm, {}).get("user", {})
            who = user.get("shortName") or user.get("longName") or frm[-4:]
            self._incoming(who, text, dm, packet.get("rxSnr"), frm if dm else None)
        except Exception:  # noqa: BLE001
            pass

    def _on_lost(self, interface=None):
        if interface is None or interface is self.iface:
            self.lost = True

    def _mt_open(self):
        from meshtastic.tcp_interface import TCPInterface
        return TCPInterface(hostname=self.cfg.get("mesh_host", "localhost"))

    async def _mc_open(self, MeshCore):
        mc = await MeshCore.create_tcp(self.cfg.get("meshcore_host", "127.0.0.1"),
                                       int(self.cfg.get("meshcore_port", 5000)))
        if mc is None:
            raise RuntimeError("meshcore-pi not answering on port 5000")
        return mc

    def _run_meshtastic(self):
        try:
            import meshtastic  # noqa: F401
            from pubsub import pub
        except ImportError:
            self.state = "not installed"
            self.err = "Run install-lora.sh"
            return
        if not getattr(self, "_subscribed", False):
            pub.subscribe(self._on_text, "meshtastic.receive.text")
            pub.subscribe(self._on_lost, "meshtastic.connection.lost")
            self._subscribed = True
        try:
            self.iface = self._mt_open()
            info = self.iface.getMyNodeInfo() or {}
            user = info.get("user", {})
            self.my_id = user.get("id", "")
            self.my_name = user.get("shortName") or user.get("longName") or "me"
            try:
                ch = self.iface.localNode.channels[self.cfg.get("mesh_channel", 0)]
                self.chan_name = ch.settings.name or "Primary"
            except Exception:  # noqa: BLE001
                self.chan_name = "Primary"
            self.state = "connected"
            self.err = ""
            while not self.stop_flag and not self.lost:
                try:
                    m = self.outbox.get(timeout=0.5)
                except queue.Empty:
                    continue
                try:
                    if m.get("peer"):                       # direct message to one node
                        self.iface.sendText(m["text"], destinationId=m["peer"], wantAck=True)
                        lora_log("Meshtastic DM sent to %s" % m["peer"])
                    else:
                        self.iface.sendText(m["text"], channelIndex=self.cfg.get("mesh_channel", 0))
                    m["ok"] = True
                except Exception as e:  # noqa: BLE001
                    m["ok"] = False
                    self.err = str(e)[:60]
                    self.lost = True
        except Exception as e:  # noqa: BLE001
            self.state = "no radio service"
            self.err = str(e)[:60]
        finally:
            try:
                if self.iface:
                    self.iface.close()
            except Exception:  # noqa: BLE001
                pass
            self.iface = None

    # ---- MeshCore (Squatch Mesh is MeshCore firmware, so it talks here too)
    def _run_meshcore(self):
        try:
            from meshcore import MeshCore, EventType
        except ImportError:
            self.state = "not installed"
            self.err = "Run install-lora.sh"
            return
        try:
            asyncio.run(self._mc_main(MeshCore, EventType))
        except Exception as e:  # noqa: BLE001
            self.state = "no radio service"
            self.err = str(e)[:60]
        self.mc = None

    async def _mc_main(self, MeshCore, EventType):
        mc = await self._mc_open(MeshCore)
        self.mc = mc
        info = getattr(mc, "self_info", None) or {}
        self.my_name = info.get("name") or "me"
        self.chan_name = "Public"
        chan = int(self.cfg.get("meshcore_channel", 0))
        heard = set()

        async def on_chan(ev):
            p = ev.payload or {}
            if p.get("channel_idx", 0) != chan or self.net != "meshcore":
                return
            text = p.get("text", "")
            who, sep, body = text.partition(": ")   # MeshCore puts "Name: " in front
            if not sep or len(who) > 32:
                who, body = "?", text
            heard.add(who)
            self.nodes_heard = len(heard) + len(getattr(mc, "contacts", {}) or {})
            self._incoming(who, body, False, p.get("SNR"))

        async def on_dm(ev):
            p = ev.payload or {}
            if self.net != "meshcore":
                return
            prefix = p.get("pubkey_prefix", "")
            who, key = prefix[:6] or "?", prefix
            try:
                c = mc.get_contact_by_key_prefix(prefix)
                if c:
                    who = c.get("adv_name") or who
                    key = c.get("public_key") or key
            except Exception:  # noqa: BLE001
                pass
            self._incoming(who, p.get("text", ""), True, p.get("SNR"), key)

        async def on_contact(ev):
            p = ev.payload or {}
            lora_log("MeshCore heard advert / new contact: %s" % (p.get("adv_name") or p.get("public_key", "")[:12]))
            try:
                await mc.commands.get_contacts()           # keep the contact list fresh
            except Exception:  # noqa: BLE001
                pass

        mc.subscribe(EventType.CHANNEL_MSG_RECV, on_chan)
        mc.subscribe(EventType.CONTACT_MSG_RECV, on_dm)
        for evname in ("NEW_CONTACT", "ADVERTISEMENT"):
            ev = getattr(EventType, evname, None)
            if ev is not None:
                mc.subscribe(ev, on_contact)
        try:
            await mc.commands.get_contacts()
        except Exception:  # noqa: BLE001
            pass
        self.nodes_heard = len(getattr(mc, "contacts", {}) or {})
        await mc.start_auto_message_fetching()
        try:
            await mc.commands.send_advert(flood=True)   # let others see us and DM us
        except Exception:  # noqa: BLE001
            pass
        self.state = "connected"
        self.err = ""
        t_refresh = time.monotonic()
        try:
            while not self.stop_flag and not self.lost:
                if getattr(mc, "is_connected", True) is False:
                    break
                if time.monotonic() - t_refresh > 60:          # fresh positions (ours and theirs)
                    t_refresh = time.monotonic()
                    for cmd in ("send_appstart", "get_contacts"):
                        try:
                            await getattr(mc.commands, cmd)()
                        except Exception:  # noqa: BLE001
                            pass
                try:
                    m = self.outbox.get_nowait()
                except queue.Empty:
                    await asyncio.sleep(0.3)
                    continue
                if m["text"].strip().lower() == "/advert":
                    r = await mc.commands.send_advert(flood=True)
                elif m.get("peer"):                         # direct message to one contact
                    c = None
                    try:
                        c = mc.get_contact_by_key_prefix(m["peer"][:12])
                    except Exception:  # noqa: BLE001
                        pass
                    if c is None:
                        try:
                            await mc.commands.get_contacts()
                            c = mc.get_contact_by_key_prefix(m["peer"][:12])
                        except Exception:  # noqa: BLE001
                            pass
                    if c is None:
                        m["ok"] = False
                        self.err = "not in contacts - ask them to send an advert"
                        lora_log("MeshCore DM to %s failed: not in contacts" % m["peer"][:12])
                        continue
                    r = await mc.commands.send_msg(c, m["text"])
                    lora_log("MeshCore DM sent to %s: %s" % (c.get("adv_name", "?"),
                                                            getattr(getattr(r, "type", None), "name", "sent")))
                else:
                    r = await mc.commands.send_chan_msg(chan, m["text"])
                m["ok"] = getattr(r, "type", None) != EventType.ERROR
                if not m["ok"]:
                    self.err = str(getattr(r, "payload", ""))[:60]
        finally:
            try:
                await mc.disconnect()
            except Exception:  # noqa: BLE001
                pass

    # ---- main loop
    def run(self):
        if not self.cfg.get("lora", True):
            return
        while not self.stop_flag:
            if self.switching:
                time.sleep(0.5)
                continue
            self.state = "connecting"
            self.lost = False
            self.nodes_heard = 0
            if self.net == "meshcore":
                self._run_meshcore()
            else:
                self._run_meshtastic()
            if self.stop_flag:
                break
            if self.state == "connected":
                self.state = "reconnecting"
            for _ in range(8):
                if self.stop_flag or self.switching:
                    break
                time.sleep(0.5)

# ---------------------------------------------------------------- LoRa boards on USB
# XIAO ESP32-S3 / XIAO nRF52840 (+ Wio-SX1262), RAK, T-Echo... running Meshtastic or
# MeshCore "companion USB" firmware. Each one is its own radio, so with the cap you can
# be on MeshCore and Meshtastic at the same time.
LORA_USB_VIDS = {0x303A: "ESP32", 0x2886: "XIAO", 0x239A: "nRF52", 0x1915: "nRF52"}
# Boards sitting in their bootloader (waiting for firmware). Never poke these.
LORA_BOOTLOADERS = {(0x239A, 0x810B), (0x2886, 0x0045), (0x239A, 0x0029), (0x303A, 0x0002)}


def usb_lora_ports(cfg):
    """USB serial ports that look like LoRa boards (by USB maker ID), plus any forced in config."""
    try:
        from serial.tools import list_ports
    except ImportError:
        return []
    forced = set(cfg.get("lora_ports", []))
    skip = set(cfg.get("not_lora_ports", [])) | ({cfg["gps_port"]} if cfg.get("gps_port") else set())
    out = []
    for p in list_ports.comports():
        if p.device in skip or not (p.device in forced or p.vid in LORA_USB_VIDS):
            continue
        name = (p.product or "").strip()
        boot = "boot" in name.lower() or "dfu" in name.lower() or (p.vid, p.pid) in LORA_BOOTLOADERS
        if not name or name.lower() in ("usb jtag/serial debug unit", "usb single serial", "cdc"):
            name = "%s board" % LORA_USB_VIDS.get(p.vid, "USB")
        out.append(dict(port=p.device, key="%04x:%s" % (p.vid or 0, p.serial_number or p.device), name=name[:22],
                        boot=boot))
    return out


class UsbMesh(Mesh):
    """One LoRa board on USB. Works out whether it runs Meshtastic or MeshCore by asking it."""

    def __init__(self, cfg, hub, info):
        super().__init__(cfg, hub)
        self.port, self.key, self.label = info["port"], info["key"], info["name"]
        self.boot = info.get("boot", False)
        self.net = cfg.get("usb_lora", {}).get(self.key) or ""
        self.state = "checking firmware" if not self.net else "connecting"
        if self.boot:
            self.net = ""
            self.state = "in bootloader"
            self.err = "Waiting for firmware: flash Meshtastic or MeshCore Companion USB"

    def switch(self, net=None):
        pass                       # a USB board's network is whatever firmware it runs

    def _mt_open(self):
        from meshtastic.serial_interface import SerialInterface
        try:
            return SerialInterface(devPath=self.port, timeout=30)
        except TypeError:          # older library without timeout
            return SerialInterface(devPath=self.port)

    async def _mc_open(self, MeshCore):
        mc = await asyncio.wait_for(MeshCore.create_serial(self.port, 115200), 15)
        if mc is None:
            raise RuntimeError("no answer from %s" % os.path.basename(self.port))
        return mc

    def _probe(self):
        """Ask the board: MeshCore first (quick), then Meshtastic. Never lets an error escape."""
        try:
            return self._probe_inner()
        except BaseException:  # noqa: BLE001  (SystemExit from a library must not end Gravy)
            log_err("usb lora probe %s" % self.port)
            return ""

    def _probe_inner(self):
        try:
            from meshcore import MeshCore

            async def try_mc():
                mc = None
                try:
                    mc = await asyncio.wait_for(MeshCore.create_serial(self.port, 115200), 10)
                    return mc is not None and bool(getattr(mc, "self_info", None))
                finally:
                    if mc is not None:
                        try:
                            await mc.disconnect()
                        except Exception:  # noqa: BLE001
                            pass
            if asyncio.run(try_mc()):
                return "meshcore"
        except Exception:  # noqa: BLE001
            pass
        if self.stop_flag:
            return ""
        try:
            import meshtastic  # noqa: F401
        except ImportError:
            return ""
        res = {}

        def try_mt():
            try:
                i = self._mt_open()
                res["ok"] = bool(i.getMyNodeInfo())
                i.close()
            except Exception as e:  # noqa: BLE001
                res["err"] = e
        th = threading.Thread(target=try_mt, daemon=True)
        th.start()
        th.join(40)
        return "meshtastic" if res.get("ok") else ""

    def run(self):
        delay = 5
        if self.boot:                     # don't talk to a bootloader; just wait to be unplugged
            while not self.stop_flag and os.path.exists(self.port):
                time.sleep(1)
            self.state = "unplugged"
            return
        while not self.stop_flag:
            if not os.path.exists(self.port):
                self.state = "unplugged"
                return
            if not self.net:
                self.state = "checking firmware"
                net = self._probe()
                if self.stop_flag:
                    return
                if not net:
                    self.state = "unknown firmware"
                    self.err = "Flash Meshtastic, or MeshCore 'companion USB'"
                    for _ in range(120):            # look again in a minute
                        if self.stop_flag or not os.path.exists(self.port):
                            break
                        time.sleep(0.5)
                    continue
                self.net = net
                known = self.cfg.setdefault("usb_lora", {})
                if known.get(self.key) != net:
                    known[self.key] = net
                    save_config(self.cfg)
            self.state = "connecting"
            self.lost = False
            t0 = time.time()
            try:
                if self.net == "meshcore":
                    self._run_meshcore()
                else:
                    self._run_meshtastic()
            except BaseException:  # noqa: BLE001
                log_err("usb lora %s" % self.port)
                self.state = "error"
            if self.stop_flag:
                return
            if self.state != "connected" and time.time() - t0 < 30 and os.path.exists(self.port):
                # never got going: maybe it was reflashed with the other firmware
                self.fails = getattr(self, "fails", 0) + 1
                if self.fails >= 3:
                    self.fails = 0
                    self.net = ""
            self.state = "reconnecting" if self.state == "connected" else self.state
            for _ in range(delay * 2):
                if self.stop_flag:
                    return
                time.sleep(0.5)


# ---------------------------------------------------------------- LoRa through Terminus
# Terminus (the home server) has a MeshCore radio and runs meshcore-hub, whose web API is
# reachable over Tailscale. When this Cardputer has no MeshCore radio of its own (the cap
# is off, no USB board), MeshCore chat goes through it: messages go out from Terminus's
# radio, under Terminus's name, and what Terminus hears comes back here. As soon as the
# cap or a USB board is on MeshCore again, that radio takes over.
class TerminusMesh(Mesh):
    label = "Terminus"
    POLL_ACTIVE, POLL_IDLE = 4, 30     # seconds between checks: while it's the radio in use / not

    def __init__(self, cfg, hub):
        super().__init__(cfg, hub=hub)
        self.net = "meshcore"
        self.url = str(cfg.get("terminus_url") or "").rstrip("/")
        self.my_name = "Terminus"
        self.chan_name = "Public"
        self.last_id = ""
        self.contacts_cache = []         # hub contacts: key, name, type, last_advert, path_len, lat, lon
        self.radio_key = ""              # Terminus's own MeshCore key (to DM it from the cap)
        self.channels = {}
        self.t_contacts = 0.0

    def switch(self, net=None):          # Terminus's radio is MeshCore only
        pass

    def _http(self, path, body=None, timeout=8):
        import urllib.request
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.url + path, data=data, method="POST" if data else "GET")
        if data is not None:
            req.add_header("Content-Type", "application/json")
            req.add_header("X-Mesh", "1")       # the hub refuses POSTs without it
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:      # noqa: F821 (urllib.error comes with urllib.request)
            try:
                return e.code, json.loads(e.read() or b"{}")
            except ValueError:
                return e.code, {}

    def in_use(self):
        """True while the hub would pick this link for MeshCore (no radio of our own on it)."""
        return self.hub is not None and self.hub.link_for("meshcore") is self

    def _refresh_contacts(self):
        code, st = self._http("/api/contacts")
        if code == 200:
            self.radio_key = (st.get("radio") or {}).get("public_key") or self.radio_key
            self.contacts_cache = st.get("contacts") or []
            self.channels = {c.get("idx"): c.get("name") for c in st.get("channels") or []}
            chan = int(self.cfg.get("meshcore_channel", 0))
            self.chan_name = self.channels.get(chan) or "Public"
            self.nodes_heard = len(self.contacts_cache)
            self.t_contacts = time.time()

    def _key_for(self, prefix):
        for c in self.contacts_cache:
            if prefix and str(c.get("key", "")).startswith(prefix):
                return c.get("key"), c.get("name")
        return prefix, None

    def _poll(self):
        code, d = self._http("/api/since?after=" + (self.last_id or "0"))
        if code != 200:
            raise OSError("hub answered %s" % code)
        if not self.last_id:              # first contact: start from now, don't replay the log
            self.last_id = d.get("last") or "0"
            return
        chan = int(self.cfg.get("meshcore_channel", 0))
        for m in d.get("messages") or []:
            self.last_id = max(self.last_id, str(m.get("id", "")))
            if m.get("dir") == "out" or not self.in_use():
                continue                  # ours, or the cap/USB radio heard it itself
            text = m.get("text") or ""
            if m.get("type") == "CHAN":
                if m.get("channel_idx", 0) != chan:
                    continue
                who, sep, body = text.partition(": ")
                if not sep or len(who) > 32:
                    who, body = "?", text
                self._incoming(who, body, False, m.get("SNR"))
            elif m.get("type") == "PRIV":
                # DMs to Terminus. Leave out the pager's machine traffic (positions, bot commands).
                word = text.strip().split(" ")[0].lower().lstrip("!/") if text.strip() else ""
                if text.startswith("#pos ") or word in ("ping", "status", "last", "help"):
                    continue
                key, name = self._key_for(m.get("pubkey_prefix", ""))
                self._incoming(name or m.get("from") or "?", text, True, m.get("SNR"), key)
        if d.get("last"):
            self.last_id = max(self.last_id, d["last"])

    def _send(self, m):
        t = m["text"].strip()
        if t.lower() == "/advert":
            code, r = self._http("/api/advert", {"flood": True})
        else:
            to = m.get("peer") or "ch:%d" % int(self.cfg.get("meshcore_channel", 0))
            code, r = self._http("/api/send", {"to": to, "text": t})
        m["ok"] = code == 200
        if not m["ok"]:
            self.err = (r.get("error") or "Terminus answered %s" % code)[:60]
            lora_log("via Terminus failed: %s" % self.err)

    def list_contacts(self):
        out = []
        if self.radio_key:     # Terminus itself: its chat holds the P S L H shortcuts
            out.append(dict(key=self.radio_key, name="Terminus", last=time.time(), lat=None, lon=None,
                            alt=None, pos_t=0, hops=None))
        for c in self.contacts_cache:
            if c.get("type") not in ("chat", 1, None):
                continue
            out.append(dict(key=c.get("key"), name=c.get("name") or str(c.get("key", ""))[:6],
                            last=c.get("last_advert") or 0, lat=c.get("lat") or None, lon=c.get("lon") or None,
                            alt=None, pos_t=c.get("last_advert") or 0, hops=c.get("path_len")))
        return out

    def own_position(self):
        return None

    def node_count(self):
        return self.nodes_heard

    def run(self):
        if not self.url or not self.cfg.get("lora_terminus", True):
            self.state = "off"
            return
        while not self.stop_flag:
            try:
                if self.state != "connected" or time.time() - self.t_contacts > 60:
                    self._refresh_contacts()
                self._poll()
                if self.state != "connected":
                    lora_log("Terminus hub reachable (%s)" % self.url)
                self.state, self.err = "connected", ""
                deadline = time.time() + (self.POLL_ACTIVE if self.in_use() else self.POLL_IDLE)
                while not self.stop_flag and time.time() < deadline:
                    try:
                        m = self.outbox.get(timeout=0.3)
                    except queue.Empty:
                        continue
                    try:
                        self._send(m)
                    except Exception:  # noqa: BLE001
                        m["ok"] = False
                        raise
            except Exception as e:  # noqa: BLE001  (no Tailscale, Terminus down...)
                if self.state == "connected":
                    lora_log("Terminus hub lost: %s" % e)
                self.state, self.err = "can't reach Terminus", str(e)[:60]
                while not self.outbox.empty():       # anything queued fails rather than waits
                    try:
                        self.outbox.get_nowait()["ok"] = False
                    except queue.Empty:
                        break
                for _ in range(40):
                    if self.stop_flag:
                        break
                    time.sleep(0.5)


class MeshHub(threading.Thread):
    """All LoRa radios together: the cap plus any USB boards. Looks like one Mesh to the UI.
    .net is the network the chat screen shows; whichever radio is on it does the talking."""

    def __init__(self, cfg):
        super().__init__(daemon=True)
        self.cfg = cfg
        self.lock = threading.Lock()
        self.msgs = []
        self.unread = 0
        self.alert = ("", 0.0)
        self.stop_flag = False
        self.hist_path = os.path.join(CONFIG_DIR, "chat.jsonl")
        self.dm_seen = {}                  # (net, peer) -> time we last read that DM thread
        Mesh._load_history(self)
        self.cap = Mesh(cfg, hub=self)
        self.usb = {}                      # port -> UsbMesh
        self.terminus = TerminusMesh(cfg, self)
        self.net = cfg.get("lora_view") or self.cap.net

    # ---- which radio serves what
    def links(self):
        return [self.cap] + list(self.usb.values()) + [self.terminus]

    def link_for(self, net=None):
        net = net or self.net
        ready = [l for l in self.usb.values() if l.net == net]
        if not (net == "meshcore" and self.cfg.get("lora_route") == "terminus"
                and self.terminus.state == "connected"):
            for l in ready:
                if l.state == "connected":
                    return l
        # "Always through Terminus" (R in its chat), or the cap is off this Cardputer (or its radio
        # isn't up): Terminus's radio stands in. If Terminus can't be reached, our own radio does.
        if net == "meshcore" and self.terminus.state == "connected" and (
                self.cfg.get("lora_route") == "terminus"
                or not (self.cap.net == net and self.cap.state == "connected")):
            return self.terminus
        if self.cap.net == net and (self.cap.state != "off" or not ready):
            return self.cap
        return ready[0] if ready else None

    def _cur(self):
        return self.link_for() or self.cap

    @property
    def state(self):
        l = self.link_for()
        if l is not None:
            return l.state
        if self.cap.switching:
            return "switching"
        return "no radio on this network"

    @property
    def err(self):
        return self._cur().err

    @property
    def my_name(self):
        return self._cur().my_name

    @property
    def chan_name(self):
        return self._cur().chan_name

    @property
    def switching(self):
        return self.cap.switching

    def via(self):
        l = self.link_for()
        if l is self.terminus:
            return "via Terminus"
        return "" if l is None or l is self.cap else "USB " + l.label

    def node_count(self):
        l = self.link_for()
        return l.node_count() if l else 0

    def other_net(self):
        return "meshtastic" if self.net == "meshcore" else "meshcore"

    # ---- messages
    def _add(self, m, link):
        m.setdefault("net", link.net)
        m.setdefault("via", link.label)
        with self.lock:
            if not m.get("me"):       # same message heard by two radios: keep one
                for o in self.msgs[-40:]:
                    if (not o.get("me") and o.get("net") == m["net"] and o.get("who") == m.get("who")
                            and o.get("text") == m.get("text") and abs(o["t"] - m["t"]) < 90):
                        return False
            self.msgs.append(m)
            del self.msgs[:-400]
        Mesh._save(self, m)
        return True

    def _incoming(self, link, who, text, dm=False, snr=None, peer=None):
        m = dict(t=time.time(), net=link.net, who=who, text=text, me=False, dm=dm, snr=snr, ok=None,
                 peer=peer, peer_name=who if dm else None)
        if self._add(m, link):
            if m["net"] == self.net:
                self.unread += 1
            self.alert = ("%s from %s" % ("DM" if dm else NETS.get(m["net"], "LoRa"), who), time.time())

    def visible(self, peer=None):
        with self.lock:
            return [m for m in self.msgs if m.get("net") == self.net and in_thread(m, peer)]

    def contacts(self):
        l = self.link_for()
        with self.lock:
            msgs = list(self.msgs)
        return merge_contacts(l.list_contacts() if l else [], msgs, self.net, self.dm_seen)

    def board_position(self):
        """GPS position from a USB LoRa board (not the cap: its MeshCore location is typed in by hand)."""
        for l in list(self.usb.values()):
            if l.state != "connected":
                continue
            p = l.own_position()
            if p:
                return p[0], p[1], p[2], "USB " + l.label
        return None

    def dm_unread(self):
        return sum(c["unread"] for c in self.contacts())

    def mark_read(self, peer):
        self.dm_seen[(self.net, peer)] = time.time()

    def send(self, text, peer=None, peer_name=None):
        l = self.link_for()
        text = text.strip()[:150 if self.net == "meshcore" else 200]
        if not text:
            return
        m = dict(t=time.time(), net=self.net, who=(l.my_name if l else "") or "me", text=text, me=True,
                 dm=bool(peer), snr=None, ok=None if l else False, peer=peer, peer_name=peer_name)
        self._add(m, l or self.cap)
        if l is not None:
            l.outbox.put(m)

    def switch(self, net=None):
        """Show the other network. Instant if a radio is already on it; otherwise the cap swaps."""
        net = net or self.other_net()
        self.net = net
        self.cfg["lora_view"] = net
        save_config(self.cfg)
        self.unread = 0
        if self.link_for(net) is None and self.cap.net != net and self.cfg.get("lora", True):
            self.cap.switch(net)

    # ---- USB boards come and go
    def run(self):
        self.cap.start()
        self.terminus.start()
        while not self.stop_flag:
            if self.cfg.get("lora_usb", True):
                found = {p["port"]: p for p in usb_lora_ports(self.cfg)}
                for port, info in found.items():
                    l = self.usb.get(port)
                    if l is None or not l.is_alive():
                        l = UsbMesh(self.cfg, self, info)
                        self.usb[port] = l
                        l.start()
                for port in list(self.usb):
                    if port not in found:
                        self.usb.pop(port).stop_flag = True
            # a board was unplugged (or never came back): show the cap's network again
            if (self.link_for(self.net) is None and not self.cap.switching
                    and self.cap.net != self.net and self.cap.state != "off"):
                self.net = self.cap.net
                self.cfg["lora_view"] = self.net
                save_config(self.cfg)
            for _ in range(8):
                if self.stop_flag:
                    break
                time.sleep(0.5)
        for l in self.links():
            l.stop_flag = True


# ---------------------------------------------------------------- ADS-B (aircraft)
EMERGENCY_SQUAWKS = {"7500": "HIJACK squawk", "7600": "Radio failure squawk", "7700": "EMERGENCY squawk"}


class ADSB(threading.Thread):
    """Aircraft from an RTL-SDR dongle, via readsb / dump1090's aircraft.json.

    Logs one record per aircraft per session in WDGWars' aircraft format:
    {icao, callsign, lat, lon, alt_ft, speed_kt, heading, first_seen (UTC), type: "ADSB"}."""

    PATHS = ["/run/readsb/aircraft.json", "/run/dump1090-fa/aircraft.json",
             "/run/dump1090/aircraft.json", "/run/dump1090-mutability/aircraft.json",
             "/run/adsbfi-feed/aircraft.json"]
    UAT_PATHS = ["/run/skyaware978/aircraft.json", "/run/dump978-fa/aircraft.json"]

    def __init__(self, cfg, store, gps):
        super().__init__(daemon=True)
        self.cfg, self.store, self.gps = cfg, store, gps
        self.planes = {}             # icao -> dict
        self.state = "off"
        self.path = ""
        self.lock = threading.Lock()
        self.log_path = ""
        self.dirty = False
        self.last_write = 0.0
        self.total = 0
        self.stop_flag = False
        self.alerted = set()
        self.sources = []

    def _find(self):
        cands = [self.cfg["adsb_json"]] if self.cfg.get("adsb_json") else self.PATHS
        found = [p for p in cands if os.path.exists(p)][:1]
        found += [p for p in self.UAT_PATHS if os.path.exists(p)][:1]
        return found

    def run(self):
        if not self.cfg.get("adsb", True):
            return
        self.state = "no receiver"
        while not self.stop_flag:
            paths = self._find()
            if not paths:
                self.state = "no receiver"
                time.sleep(5)
                continue
            self.path = paths[0]
            self.sources = ["UAT 978" if "978" in p else "1090" for p in paths]
            ok = False
            for p in paths:
                try:
                    with open(p) as f:
                        j = json.load(f)
                    self.update(j, src="UAT" if "978" in p else "1090")
                    ok = True
                except (OSError, ValueError):
                    pass
            self.state = "receiving" if ok else "receiver not answering"
            if self.dirty and time.time() - self.last_write > 15:
                self.write()
            time.sleep(1)
        self.write()

    def update(self, j, now=None, src="1090"):
        now = now or time.time()
        fx = self.gps.snapshot()
        new = []
        with self.lock:
            for a in j.get("aircraft", []):
                icao = str(a.get("hex", "")).upper()
                if not icao or icao.startswith("~") or float(a.get("seen", 0) or 0) > 60:
                    continue                         # skip TIS-B/non-ICAO and stale entries
                p = self.planes.get(icao)
                if p is None:
                    p = dict(icao=icao, callsign="", lat=None, lon=None, alt_ft=None, speed_kt=None,
                             heading=None, squawk="", category="", rssi=None, first=now, last=now,
                             first_seen=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
                             dist_km=None, src=src)
                    self.planes[icao] = p
                    new.append(p)
                    self.total += 1
                p["last"] = now
                fl = str(a.get("flight", "") or "").strip()
                if fl:
                    p["callsign"] = fl
                if a.get("lat") is not None and a.get("lon") is not None:
                    if p["lat"] is None:
                        self.dirty = True
                    p["lat"], p["lon"] = float(a["lat"]), float(a["lon"])
                alt = a.get("alt_baro", a.get("altitude"))
                if alt == "ground":
                    p["alt_ft"] = 0
                elif isinstance(alt, (int, float)):
                    p["alt_ft"] = int(alt)
                if isinstance(a.get("gs", a.get("speed")), (int, float)):
                    p["speed_kt"] = int(a.get("gs", a.get("speed")))
                if isinstance(a.get("track"), (int, float)):
                    p["heading"] = int(a["track"])
                p["squawk"] = str(a.get("squawk", p["squawk"]) or "")
                p["category"] = str(a.get("category", p["category"]) or "")
                if isinstance(a.get("rssi"), (int, float)):
                    p["rssi"] = a["rssi"]
                if fx.valid and p["lat"] is not None:
                    p["dist_km"] = meters(fx.lat, fx.lon, p["lat"], p["lon"]) / 1000
                self._check_alerts(p, now)
            for icao in [k for k, v in self.planes.items() if now - v["last"] > 3600]:
                pass                                   # keep the whole session for the log
        if new:
            with self.store.lock:
                for p in new:
                    self.store._fresh("plane", "ADSB:" + p["icao"], -60, "")

    def _check_alerts(self, p, now):
        msg = ""
        if p["squawk"] in EMERGENCY_SQUAWKS:
            msg = "%s %s" % (EMERGENCY_SQUAWKS[p["squawk"]], p["callsign"] or p["icao"])
            cat, key = "police", "sq" + p["squawk"]
        elif p["category"] == "A7" and p["alt_ft"] is not None and p["alt_ft"] < 2500 and \
                p["dist_km"] is not None and p["dist_km"] < 5:
            msg = "Helicopter low nearby %s %dft" % (p["callsign"] or p["icao"], p["alt_ft"])
            cat, key = "drone", "heli"
        if not msg or (p["icao"], key) in self.alerted:
            return
        self.alerted.add((p["icao"], key))
        sig = dict(id="adsb-" + key, label=msg.split(" %s" % (p["callsign"] or p["icao"]))[0],
                   cat=cat, conf="high")
        with self.store.lock:
            self.store.notable["adsb:%s:%s" % (p["icao"], key)] = dict(
                sig=sig, kind="adsb", name=p["callsign"] or p["icao"], rssi=int(p["rssi"] or 0),
                first=now, last=now, node="", mac="")
            self.store.alert = (msg, now)
            self.store.alert_cat = cat
            self.store.note(msg)
            self.store._fresh("notable:" + cat, "ADSB:" + p["icao"], -60, "")

    def records(self):
        with self.lock:
            out = []
            for p in self.planes.values():
                if p["lat"] is None:
                    continue
                out.append(dict(icao=p["icao"], callsign=p["callsign"], lat=round(p["lat"], 5),
                                lon=round(p["lon"], 5), alt_ft=p["alt_ft"] or 0,
                                speed_kt=p["speed_kt"] or 0, heading=p["heading"] or 0,
                                first_seen=p["first_seen"], type="ADSB"))
            return out

    def write(self):
        recs = self.records()
        if not recs:
            return
        d = os.path.expanduser(self.cfg.get("log_dir", "~/wardrive"))
        try:
            os.makedirs(d, exist_ok=True)
            if not self.log_path:
                self.log_path = os.path.join(d, "adsb-%s.json" % datetime.now().strftime("%Y%m%d-%H%M%S"))
            tmp = self.log_path + ".tmp"
            with open(tmp, "w") as f:
                json.dump(recs, f, indent=0)
            os.replace(tmp, self.log_path)
            self.dirty = False
            self.last_write = time.time()
        except OSError:
            pass

    def rotate(self):
        """Finish the current log so it can be uploaded; new aircraft start a fresh file."""
        self.write()
        with self.lock:
            self.planes = {k: v for k, v in self.planes.items() if v["lat"] is None}
        self.log_path = ""


# ---------------------------------------------------------------- SDR (RTL-SDR dongles)
SDR_ROLES = ["off", "adsb", "uat", "ism", "noaa", "airband", "aprs", "sonde", "spectrum"]
ROLE_LABEL = {"off": "Off", "adsb": "ADS-B 1090", "uat": "UAT 978", "ism": "Sensors/TPMS",
              "noaa": "Weather radio", "airband": "Airband audio", "aprs": "APRS",
              "sonde": "Weather balloons", "spectrum": "Spectrum"}
SERVICE_ROLES = {"adsb", "uat", "sonde"}          # run as system services (switched via gravy-sdr)
SDR_HELPER = "/usr/local/sbin/gravy-sdr"
NOAA_FREQS = [162.400, 162.425, 162.450, 162.475, 162.500, 162.525, 162.550]
EAS_EVENTS = {
    "TOR": "Tornado Warning", "TOA": "Tornado Watch", "SVR": "Severe Thunderstorm Warning",
    "SVA": "Severe Thunderstorm Watch", "EWW": "Extreme Wind Warning", "FFW": "Flash Flood Warning",
    "FFA": "Flash Flood Watch", "FLW": "Flood Warning", "FLA": "Flood Watch", "BZW": "Blizzard Warning",
    "WSW": "Winter Storm Warning", "WSA": "Winter Storm Watch", "HWW": "High Wind Warning",
    "HWA": "High Wind Watch", "SQW": "Snow Squall Warning", "DSW": "Dust Storm Warning",
    "FRW": "Fire Warning", "SPS": "Special Weather Statement", "SVS": "Severe Weather Statement",
    "FFS": "Flash Flood Statement", "FLS": "Flood Statement", "CEM": "Civil Emergency Message",
    "EVI": "Evacuation Immediate", "SPW": "Shelter in Place Warning", "CAE": "Child Abduction Emergency",
    "LAE": "Local Area Emergency", "HMW": "Hazardous Materials Warning", "CDW": "Civil Danger Warning",
    "EAN": "Emergency Action Notification", "NPT": "National Periodic Test",
    "RWT": "Required Weekly Test", "RMT": "Required Monthly Test", "ADR": "Administrative Message",
    "DMO": "Practice/Demo", "BLU": "Blue Alert", "TSW": "Tsunami Warning", "HUW": "Hurricane Warning",
}
EAS_QUIET = {"RWT", "RMT", "NPT", "DMO", "ADR"}
SPECTRUM_BANDS = [("433 MHz gadgets", 432.0, 435.0), ("315 MHz fobs/TPMS", 314.0, 316.0),
                  ("915 MHz ISM", 902.0, 928.0), ("2 m ham", 144.0, 148.0),
                  ("FRS/GMRS radios", 462.5, 467.8), ("Airband", 118.0, 137.0),
                  ("70 cm ham", 420.0, 450.0), ("Weather radio", 162.3, 162.6),
                  ("Balloons 400-406", 400.0, 406.0), ("FM broadcast", 88.0, 108.0)]


def list_dongles(root="/sys/bus/usb/devices"):
    """RTL2832-based dongles found on USB, read straight from sysfs."""
    out = []
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return out

    def rd(d, n):
        try:
            with open(os.path.join(d, n)) as f:
                return f.read().strip()
        except OSError:
            return ""
    for n in names:
        d = os.path.join(root, n)
        if rd(d, "idVendor").lower() == "0bda" and rd(d, "idProduct").lower() in ("2832", "2838"):
            out.append(dict(serial=rd(d, "serial") or "?", product=rd(d, "product") or "RTL-SDR",
                            maker=rd(d, "manufacturer"), port=n))
    return out


def parse_eas(line):
    """multimon-ng EAS line -> dict, or None.  'EAS: ZCZC-WXR-TOR-031157+0030-3290000-KCYS/NWS-'"""
    i = line.find("ZCZC-")
    if i < 0:
        return None
    hdr = line[i:].strip()
    parts = hdr.split("-")
    if len(parts) < 6:
        return None
    try:
        org, eee = parts[1], parts[2]
        locs, rest = [], parts[3:]
        k = 0
        while k < len(rest) and "+" not in rest[k]:
            locs.append(rest[k])
            k += 1
        loc_last, dur = rest[k].split("+")
        locs.append(loc_last)
        issued = rest[k + 1]
        sender = rest[k + 2] if k + 2 < len(rest) else ""
        hrs, mins = int(dur[:2]), int(dur[2:4])
    except (ValueError, IndexError):
        return None
    name = EAS_EVENTS.get(eee, "Alert " + eee)
    level = ("test" if eee in EAS_QUIET else
             "warning" if eee.endswith("W") or eee in ("TOR", "SVR", "CEM", "EVI", "EAN", "CAE",
                                                         "LAE", "BLU") else
             "watch" if eee.endswith("A") else "statement")
    return dict(header=hdr, org=org, code=eee, event=name, level=level, fips=locs,
                minutes=hrs * 60 + mins, issued=issued, sender=sender.rstrip("-"), t=time.time())


def _aprs_uncompressed(s):
    """'4152.00N/10340.00W>' -> (lat, lon, symbol) or None."""
    try:
        lat = int(s[0:2]) + float(s[2:7].replace(" ", "0")) / 60
        if s[7] == "S":
            lat = -lat
        elif s[7] != "N":
            return None
        lon = int(s[9:12]) + float(s[12:17].replace(" ", "0")) / 60
        if s[17] == "W":
            lon = -lon
        elif s[17] != "E":
            return None
        return lat, lon, s[8] + s[18:19]
    except (ValueError, IndexError):
        return None


def _aprs_compressed(s):
    try:
        b91 = lambda t: sum((ord(c) - 33) * 91 ** (3 - i) for i, c in enumerate(t))
        lat = 90 - b91(s[1:5]) / 380926.0
        lon = -180 + b91(s[5:9]) / 190463.0
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            return None
        return lat, lon, s[0] + s[9]
    except (IndexError, ValueError):
        return None


def _aprs_pos(s):
    if not s:
        return None
    if s[0].isdigit():
        return _aprs_uncompressed(s)
    return _aprs_compressed(s)


def _mic_e(dest, info):
    try:
        dg = []
        for c in dest[:6]:
            if c.isdigit():
                dg.append(int(c))
            elif "A" <= c <= "J":
                dg.append(ord(c) - 65)
            elif "P" <= c <= "Y":
                dg.append(ord(c) - 80)
            elif c in "KLZ":
                dg.append(0)
            else:
                return None
        lat = dg[0] * 10 + dg[1] + (dg[2] * 10 + dg[3] + (dg[4] * 10 + dg[5]) / 100) / 60
        if not ("P" <= dest[3] <= "Z"):
            lat = -lat
        d = ord(info[1]) - 28
        if "P" <= dest[4] <= "Z":
            d += 100
        if 180 <= d <= 189:
            d -= 80
        elif 190 <= d <= 199:
            d -= 190
        m = ord(info[2]) - 28
        if m >= 60:
            m -= 60
        h = ord(info[3]) - 28
        lon = d + (m + h / 100) / 60
        if "P" <= dest[5] <= "Z":
            lon = -lon
        return lat, lon, info[8:9] + info[7:8]
    except (IndexError, ValueError):
        return None


def parse_aprs(line):
    """multimon-ng 'APRS: SRC>DEST,PATH:INFO' -> dict(call, lat, lon, sym, text) or None."""
    i = line.find("APRS: ")
    body = line[i + 6:] if i >= 0 else line
    if ">" not in body or ":" not in body:
        return None
    head, _, info = body.partition(":")
    src, _, rest = head.partition(">")
    dest = rest.split(",")[0]
    if not src or not info:
        return None
    t, pos, name = info[0], None, src
    if t in "!=":
        pos = _aprs_pos(info[1:])
    elif t in "/@":
        pos = _aprs_pos(info[8:])
    elif t == ";" and len(info) > 18:
        name = info[1:10].strip()
        pos = _aprs_pos(info[18:])
    elif t in "`'":
        pos = _mic_e(dest, info)
    rec = dict(call=src.strip(), name=name, raw=info.strip()[:80], t=time.time(),
               lat=None, lon=None, sym="")
    if pos:
        rec["lat"], rec["lon"], rec["sym"] = pos
    return rec


class Spectrum:
    """Collects rtl_power sweeps into rows of dB values."""

    def __init__(self):
        self.rows = []               # newest last: list of dB lists
        self.f0 = self.f1 = 0.0
        self._bucket = None
        self._chunks = []

    def feed(self, line):
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 7:
            return
        try:
            stamp = parts[0] + parts[1]
            lo, hi = float(parts[2]), float(parts[3])
            vals = [float(v) for v in parts[6:] if v not in ("nan", "-nan", "")]
        except ValueError:
            return
        if self._bucket is not None and stamp != self._bucket:
            self._finish()
        self._bucket = stamp
        self._chunks.append((lo, hi, vals))

    def _finish(self):
        if self._chunks:
            self._chunks.sort()
            self.f0, self.f1 = self._chunks[0][0], self._chunks[-1][1]
            row = [v for _, _, vals in self._chunks for v in vals]
            if row:
                self.rows.append(row)
                del self.rows[:-120]
        self._chunks = []

    def peak(self):
        if not self.rows:
            return None, None
        row = self.rows[-1]
        i = max(range(len(row)), key=row.__getitem__)
        f = self.f0 + (self.f1 - self.f0) * (i + 0.5) / len(row)
        return f / 1e6, row[i]


def _thread_safe(fn):
    """Background readers: a closed pipe just ends them; anything else goes to gravy.log."""
    import functools

    @functools.wraps(fn)
    def run(*a, **kw):
        try:
            return fn(*a, **kw)
        except (ValueError, OSError):
            pass                     # the program was stopped and its pipe closed
        except Exception:  # noqa: BLE001
            log_err("radio: %s" % fn.__name__)
    return run


class SDRManager(threading.Thread):
    """Gives each dongle a job and runs the matching radio program."""

    def __init__(self, cfg, store, gps, sound=None):
        super().__init__(daemon=True)
        self.cfg, self.store, self.gps, self.snd = cfg, store, gps, sound
        self.dongles = []
        self.procs = {}              # serial -> dict(role, procs=[...], started, err)
        self.lock = threading.Lock()
        self.stop_flag = False
        self.service_state = {}      # role -> serial last applied
        self.weather = []            # decoded SAME alerts, newest last
        self.noaa_freq = float(cfg.get("noaa_freq") or 0)
        self.noaa_listen = False
        self.sensors = {}            # key -> dict(model, id, type, data, t, rssi, n)
        self.aprs = {}               # call/name -> dict
        self.sondes = {}             # serial -> dict
        self.spec = Spectrum()
        self.spec_band = 0
        self.air_idx = 0
        self.air_listen = True
        self.status = {}             # serial -> short text
        self.fails = {}              # serial -> crashes in a row (for backing off)
        self.retry_at = {}           # serial -> don't restart before this time
        self.ism_log = None
        self._udp = None

    # ---- roles
    def role(self, serial):
        return self.cfg.get("sdr_roles", {}).get(serial, "off")

    def set_role(self, serial, role):
        roles = self.cfg.setdefault("sdr_roles", {})
        if role != "off":
            for k, v in list(roles.items()):          # one dongle per job
                if v == role and k != serial:
                    roles[k] = "off"
        roles[serial] = role
        save_config(self.cfg)
        self.fails.pop(serial, None)          # a new job gets a fresh start
        self.retry_at.pop(serial, None)
        self.apply()

    def duplicate_serials(self):
        ser = [d["serial"] for d in self.dongles]
        return len(ser) != len(set(ser))

    # ---- process helpers
    def _kill(self, serial):
        info = self.procs.pop(serial, None)
        if not info:
            return
        procs = info["procs"] + ([info["player"]] if info.get("player") else [])
        for p in procs:
            try:
                p.terminate()
            except Exception:  # noqa: BLE001
                pass
        for p in procs:
            try:
                p.wait(timeout=3)
            except Exception:  # noqa: BLE001
                try:
                    p.kill()
                except Exception:  # noqa: BLE001
                    pass
            for pipe in (p.stdin, p.stdout, p.stderr):   # close them, or Python complains
                if pipe:                                  # about broken pipes later
                    try:
                        pipe.close()
                    except Exception:  # noqa: BLE001
                        pass

    @staticmethod
    def _why(info):
        """Turn the last thing a radio program printed into a short reason."""
        err = info.get("err", "")
        low = err.lower()
        if "usb_claim_interface" in low or "busy" in low:
            return "dongle busy (another job has it)"
        if "no supported devices" in low or "no matching devices" in low or "not found" in low:
            return "dongle not found"
        if "failed to open" in low:
            return "can't open dongle"
        for p in info["procs"]:
            if getattr(p, "gravy_decoder", False) and p.poll() is not None:
                return "decoder quit"
        return err[:30] or "crashed"

    def _spawn(self, args, info=None, **kw):
        import subprocess
        p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)

        def errs():
            try:
                for raw in p.stderr:
                    line = (raw if isinstance(raw, str) else raw.decode("utf-8", "replace")).strip()
                    if line and info is not None:
                        info["err"] = line
            except (OSError, ValueError):
                pass
        threading.Thread(target=errs, daemon=True).start()
        return p

    def _service(self, role, serial):
        if not self.cfg.get("sdr_roles"):
            return            # nothing assigned yet: leave existing receivers (e.g. readsb) alone
        if self.service_state.get(role) == serial:
            return
        self.service_state[role] = serial
        import subprocess

        def work():
            try:
                subprocess.run(["sudo", "-n", SDR_HELPER, role, serial or "off"], timeout=90,
                               capture_output=True)
            except Exception:  # noqa: BLE001
                pass
        threading.Thread(target=work, daemon=True).start()

    def apply(self):
        """Start/stop programs so each dongle does its assigned job."""
        with self.lock:
            present = {d["serial"] for d in self.dongles}
            want = {s: self.role(s) for s in present}
            for s in list(self.procs):
                if s not in want or want[s] != self.procs[s]["role"]:
                    self._kill(s)
            for role in SERVICE_ROLES:
                ser = next((s for s, r in want.items() if r == role), "")
                self._service(role, ser)
            for s, role in want.items():
                if role in ("off",) or role in SERVICE_ROLES or s in self.procs:
                    continue
                wait = self.retry_at.get(s, 0) - time.time()
                if wait > 0:
                    continue
                try:
                    self._start(s, role)
                except Exception as e:  # noqa: BLE001
                    self.procs.pop(s, None)
                    self.fails[s] = self.fails.get(s, 0) + 1
                    wait = min(300, 5 * 2 ** min(self.fails[s], 6))
                    self.retry_at[s] = time.time() + wait
                    self.status[s] = "can't start: %s - retry in %ds" % (str(e)[:24], wait)

    def _start(self, serial, role):
        import subprocess
        info = dict(role=role, procs=[], started=time.time())
        self.procs[serial] = info
        self.status[serial] = "starting"
        if role == "ism":
            p = self._spawn(info=info, args=["rtl_433", "-d", ":" + serial, "-F", "json", "-M", "utc", "-M", "level",
                             "-f", "315M", "-f", "433.92M", "-f", "915M", "-H", "30"], text=True)
            info["procs"].append(p)
            threading.Thread(target=self._read_ism, args=(serial, p), daemon=True).start()
        elif role == "spectrum":
            name, lo, hi = SPECTRUM_BANDS[self.spec_band]
            step = max(1000, int((hi - lo) * 1e6 / 300))
            self.spec = Spectrum()
            p = self._spawn(info=info, args=["rtl_power", "-d", serial, "-f", "%.3fM:%.3fM:%d" % (lo, hi, step),
                             "-i", "1", "-"], text=True)
            info["procs"].append(p)
            threading.Thread(target=self._read_spectrum, args=(serial, p), daemon=True).start()
        elif role in ("noaa", "aprs", "airband"):
            threading.Thread(target=self._audio_role, args=(serial, role, info), daemon=True).start()

    # ---- readers
    @_thread_safe
    def _read_ism(self, serial, p):
        for line in p.stdout:
            try:
                j = json.loads(line)
            except ValueError:
                continue
            self.status[serial] = "listening 315/433/915 MHz"
            self.handle_ism(j)
        self.status[serial] = "rtl_433 stopped"

    def handle_ism(self, j, now=None):
        now = now or time.time()
        model = str(j.get("model", "?"))
        sid = str(j.get("id", j.get("channel", "")))
        typ = str(j.get("type", ""))
        key = "%s:%s" % (model, sid)
        data = {k: v for k, v in j.items() if k not in ("time", "model", "id", "type", "mic", "mod",
                                                         "freq", "freq1", "freq2", "rssi", "snr", "noise",
                                                         "protocol", "channel")}
        e = self.sensors.get(key)
        if e is None:
            e = dict(model=model, id=sid, type=typ, n=0, first=now)
            self.sensors[key] = e
        e.update(data=data, t=now, rssi=j.get("rssi"), freq=j.get("freq"))
        e["n"] += 1
        fx = self.gps.snapshot()
        if typ == "TPMS":
            self.store.add_sensor("TPMS:" + key, "%s tire sensor" % model, fx, now)
        if self.ism_log is None:
            try:
                d = os.path.expanduser(self.cfg.get("log_dir", "~/wardrive"))
                os.makedirs(d, exist_ok=True)
                self.ism_log = open(os.path.join(d, "sensors-%s.jsonl" % datetime.now().strftime("%Y%m%d-%H%M%S")), "a")
            except OSError:
                self.ism_log = False
        if self.ism_log:
            rec = dict(j)
            if fx.valid and not self.store.zone_at(fx):
                rec["gravy_lat"], rec["gravy_lon"] = round(fx.lat, 5), round(fx.lon, 5)
            try:
                self.ism_log.write(json.dumps(rec) + "\n")
                self.ism_log.flush()
            except OSError:
                pass

    @_thread_safe
    def _read_spectrum(self, serial, p):
        for line in p.stdout:
            self.spec.feed(line)
            self.status[serial] = "sweeping %s" % SPECTRUM_BANDS[self.spec_band][0]
        self.status[serial] = "rtl_power stopped"

    def restart_role(self, role):
        with self.lock:
            for s, info in list(self.procs.items()):
                if info["role"] == role:
                    self._kill(s)
        self.apply()

    def scan_noaa(self, serial):
        """Find the strongest NOAA Weather Radio channel with a quick rtl_power sweep."""
        import subprocess
        try:
            out = subprocess.run(["rtl_power", "-d", serial, "-f", "162.375M:162.575M:5k", "-i", "2",
                                  "-1", "-"], capture_output=True, text=True, timeout=25).stdout
        except Exception:  # noqa: BLE001
            return 0.0
        sp = Spectrum()
        for ln in out.splitlines():
            sp.feed(ln)
        sp._finish()
        if not sp.rows:
            return 0.0
        row = sp.rows[-1]
        best, bestv = 0.0, -999.0
        for f in NOAA_FREQS:
            i = int((f * 1e6 - sp.f0) / (sp.f1 - sp.f0) * len(row))
            v = max(row[max(0, i - 2):i + 3] or [-999])
            if v > bestv:
                best, bestv = f, v
        return best

    @_thread_safe
    def _audio_role(self, serial, role, info):
        import subprocess
        if role == "noaa":
            if not self.noaa_freq:
                self.status[serial] = "scanning for weather radio..."
                self.noaa_freq = self.scan_noaa(serial) or 162.550
                self.cfg["noaa_freq"] = self.noaa_freq
                save_config(self.cfg)
            freq, rate, mode, extra = self.noaa_freq, 22050, "fm", ["-E", "dc"]
        elif role == "aprs":
            freq, rate, mode, extra = 144.390, 22050, "fm", []
        else:
            name, freq = self.cfg.get("airband", [["", 121.5]])[self.air_idx % max(1, len(self.cfg.get("airband", [1])))]
            rate, mode = 12000, "am"
            extra = ["-l", str(int(self.cfg.get("airband_squelch", 120)))]
        if self.procs.get(serial) is not info:
            return
        fm = self._spawn(info=info, args=["rtl_fm", "-d", serial, "-f", "%.4fM" % freq, "-M", mode, "-s", str(rate)] + extra + ["-"])
        info["procs"].append(fm)
        dec = None
        if role in ("noaa", "aprs"):
            dec = subprocess.Popen(["multimon-ng", "-t", "raw", "-a", "EAS" if role == "noaa" else "AFSK1200"]
                                   + (["-A"] if role == "aprs" else []) + ["/dev/stdin"],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   text=False)
            dec.gravy_decoder = True
            info["procs"].append(dec)
            threading.Thread(target=self._read_decoder, args=(serial, role, dec), daemon=True).start()
        self.status[serial] = "%s %.3f MHz" % ({"noaa": "weather radio", "aprs": "APRS",
                                                "airband": "airband"}[role], freq)
        player = None
        try:
            while self.procs.get(serial) is info:
                chunk = fm.stdout.read(4096)
                if not chunk:
                    break
                if dec:
                    try:
                        dec.stdin.write(chunk)
                    except (BrokenPipeError, OSError):
                        break
                listen = (role == "airband" and self.air_listen) or (role == "noaa" and self.noaa_listen)
                if listen and self.cfg.get("sound", True):
                    if player is None:
                        player = subprocess.Popen(["aplay", "-q", "-r", str(rate), "-f", "S16_LE", "-t", "raw",
                                                   "-c", "1", "-"], stdin=subprocess.PIPE,
                                                  stderr=subprocess.DEVNULL)
                        info["player"] = player
                    try:
                        player.stdin.write(chunk)
                    except (BrokenPipeError, OSError):
                        player = info["player"] = None
                elif player is not None:
                    try:
                        player.stdin.close()
                    except OSError:
                        pass
                    player = info["player"] = None
        finally:
            if self.procs.get(serial) is info:
                self.status[serial] = "radio stopped (dongle unplugged?)"

    @_thread_safe
    def _read_decoder(self, serial, role, dec):
        for raw in dec.stdout:
            line = raw.decode("ascii", "replace").strip()
            if role == "noaa":
                a = parse_eas(line)
                if a:
                    self.handle_eas(a)
            else:
                r = parse_aprs(line)
                if r:
                    self.handle_aprs(r)

    def handle_eas(self, a):
        if any(w["header"] == a["header"] for w in self.weather[-10:]):
            return                                    # repeats of the same message
        self.weather.append(a)
        del self.weather[:-50]
        try:
            d = os.path.expanduser(self.cfg.get("log_dir", "~/wardrive"))
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "weather-alerts.log"), "a") as f:
                f.write("%s  %s  %s\n" % (datetime.now().strftime("%Y-%m-%d %H:%M"), a["event"], a["header"]))
        except OSError:
            pass
        if a["level"] == "test":
            return
        now = time.time()
        cat = "weather" if a["level"] != "warning" else "storm"
        with self.store.lock:
            self.store.notable["wx:" + a["header"]] = dict(
                sig=dict(id="wx", label=a["event"], cat=cat, conf="high"), kind="wx",
                name="%d counties, %s" % (len(a["fips"]), a["sender"]), rssi=0, first=now, last=now,
                node="", mac="")
            self.store.alert = (a["event"].upper(), now)
            self.store.alert_cat = "storm" if a["level"] == "warning" else "weather"
            self.store.note("WX: %s (%s)" % (a["event"], a["sender"]))
            self.store._fresh("notable:" + cat, "WX:" + a["code"], -40, "")

    def handle_aprs(self, r):
        fx = self.gps.snapshot()
        key = r["name"] or r["call"]
        e = self.aprs.get(key, dict(n=0))
        e.update(r)
        e["n"] += 1
        if r["lat"] is not None and fx.valid:
            e["dist_km"] = meters(fx.lat, fx.lon, r["lat"], r["lon"]) / 1000
        self.aprs[key] = e

    # ---- weather balloons (radiosonde_auto_rx "payload summary" over UDP)
    @_thread_safe
    def _udp_listener(self):
        import socket
        try:
            sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sk.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sk.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            except OSError:
                pass
            sk.bind(("", int(self.cfg.get("sonde_port", 55672))))
            sk.settimeout(1)
        except OSError:
            return
        while not self.stop_flag:
            try:
                data, _ = sk.recvfrom(65536)
            except OSError:
                continue
            try:
                j = json.loads(data.decode("utf-8", "replace"))
            except ValueError:
                continue
            if j.get("type") == "PAYLOAD_SUMMARY":
                self.handle_sonde(j)

    def handle_sonde(self, j, now=None):
        now = now or time.time()
        sid = str(j.get("callsign") or j.get("serial") or "?")
        e = self.sondes.get(sid)
        new = e is None
        if new:
            e = dict(id=sid, first=now, hist=[], max_alt=0)
            self.sondes[sid] = e
        try:
            lat, lon, alt = float(j["latitude"]), float(j["longitude"]), float(j.get("altitude", 0))
        except (KeyError, TypeError, ValueError):
            return
        e.update(lat=lat, lon=lon, alt=alt, t=now, model=j.get("model", ""), freq=j.get("freq", ""),
                 speed=j.get("speed"), heading=j.get("heading"), temp=j.get("temp"))
        e["hist"].append((now, alt))
        del e["hist"][:-30]
        e["max_alt"] = max(e["max_alt"], alt)
        if len(e["hist"]) >= 2 and e["hist"][-1][0] > e["hist"][0][0]:
            e["vrate"] = (e["hist"][-1][1] - e["hist"][0][1]) / (e["hist"][-1][0] - e["hist"][0][0])
        e["phase"] = ("landed?" if alt < 3000 and e["max_alt"] > 10000 and e.get("vrate", 0) > -1 else
                      "falling" if e.get("vrate", 0) < -2 else "rising" if e.get("vrate", 0) > 2 else "")
        fx = self.gps.snapshot()
        if fx.valid:
            e["dist_km"] = meters(fx.lat, fx.lon, lat, lon) / 1000
            e["bearing"] = (math.degrees(math.atan2(
                math.sin(math.radians(lon - fx.lon)) * math.cos(math.radians(lat)),
                math.cos(math.radians(fx.lat)) * math.sin(math.radians(lat)) -
                math.sin(math.radians(fx.lat)) * math.cos(math.radians(lat)) * math.cos(math.radians(lon - fx.lon))))
                + 360) % 360
        if new:
            with self.store.lock:
                self.store.note("Weather balloon %s heard (%s)" % (sid, e["model"]))
                self.store._fresh("notable:drone", "SONDE:" + sid, -60, "")

    # ---- main loop
    def run(self):
        threading.Thread(target=self._udp_listener, daemon=True).start()
        last_set = None
        while not self.stop_flag:
            ds = list_dongles()
            sig = tuple(sorted((d["serial"], d["port"]) for d in ds))
            if sig != last_set:
                self.dongles = ds
                last_set = sig
                self.apply()
            else:
                now = time.time()
                for s, info in list(self.procs.items()):      # restart crashed programs
                    if not info["procs"] or not any(p.poll() is not None for p in info["procs"]):
                        if now - info["started"] > 120:
                            self.fails[s] = 0                 # it ran fine for a while
                        continue
                    ran = now - info["started"]
                    self.fails[s] = 0 if ran > 120 else self.fails.get(s, 0) + 1
                    wait = min(300, 5 * 2 ** min(self.fails[s], 6))
                    self.retry_at[s] = now + wait
                    self.status[s] = "stopped: %s - retry in %ds" % (self._why(info), wait)
                    with self.lock:
                        self._kill(s)
                self.apply()                          # restarts anything whose wait is over
            time.sleep(3)
        with self.lock:
            for s in list(self.procs):
                self._kill(s)


# ---------------------------------------------------------------- scanning with the Cardputer's own radios
# No Biscuit? The CardputerZero has its own Wi-Fi (2.4 GHz) and Bluetooth LE radios. Gravy can scan with
# them and log to the same WiGLE files. Wi-Fi scans need root, so they go through /usr/local/sbin/gravy-wifiscan
# (allowed in sudoers by install.sh).
WIFISCAN_HELPER = "/usr/local/sbin/gravy-wifiscan"


def _wifi_iface():
    for p in sorted(glob.glob("/sys/class/net/*/wireless")):
        return p.split("/")[4]
    return "wlan0"


def _freq_to_ch(f):
    if 2412 <= f <= 2472:
        return (f - 2407) // 5
    if f == 2484:
        return 14
    if 5000 <= f <= 5900:
        return (f - 5000) // 5
    return 0


def parse_iw_scan(text):
    """Turn `iw dev wlan0 scan` output into AP dicts Gravy's store understands."""
    import codecs
    aps, cur, section = [], None, None

    def finish(c):
        if not c:
            return
        rsn, wpa = c["rsn"], c["wpa"]
        if rsn or wpa:
            suites = " ".join(rsn + wpa)
            ent = "802.1X" in suites
            sae, psk, owe = "SAE" in suites, "PSK" in suites, "OWE" in suites
            if owe and not psk and not sae:
                sec = "[OWE]"
            elif ent:
                sec = "[WPA3_ENTERPRISE]" if sae else "[WPA2_ENTERPRISE]" if rsn else "[WPA_ENTERPRISE]"
            elif sae and psk:
                sec = "[WPA2_WPA3_PSK]"
            elif sae:
                sec = "[WPA3_PSK]"
            elif rsn and wpa:
                sec = "[WPA_WPA2_PSK]"
            else:
                sec = "[WPA2_PSK]" if rsn else "[WPA_PSK]"
        else:
            sec = "[WEP]" if c["privacy"] else "[OPEN]"
        aps.append(dict(kind="ap", ssid=c["ssid"], mac=c["mac"], ch=c["ch"] or _freq_to_ch(c["freq"]),
                        rssi=c["rssi"], sec=sec, node=None))

    for raw in text.splitlines():
        if raw.startswith("BSS "):
            finish(cur)
            mac = raw[4:21].upper()
            cur = dict(mac=mac, ssid="", freq=0, ch=0, rssi=-100, privacy=False, rsn=[], wpa=[])
            section = None
            continue
        if cur is None:
            continue
        line = raw.strip()
        if raw.startswith("\t") and not raw.startswith("\t\t"):
            section = "RSN" if line.startswith("RSN:") else "WPA" if line.startswith("WPA:") else None
        if line.startswith("freq:"):
            try:
                cur["freq"] = int(float(line.split()[1]))
            except (ValueError, IndexError):
                pass
        elif line.startswith("signal:"):
            try:
                cur["rssi"] = int(float(line.split()[1]))
            except (ValueError, IndexError):
                pass
        elif line.startswith("SSID:"):
            ssid = line[5:].strip()
            try:
                ssid = codecs.escape_decode(ssid.encode())[0].decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                pass
            cur["ssid"] = ssid.replace(",", " ")
        elif line.startswith("capability:") and "Privacy" in line:
            cur["privacy"] = True
        elif "primary channel:" in line or line.startswith("DS Parameter set: channel"):
            try:
                cur["ch"] = int(line.split()[-1])
            except ValueError:
                pass
        elif "Authentication suites:" in line and section:
            cur["rsn" if section == "RSN" else "wpa"].append(line.split(":", 1)[1])
    finish(cur)
    return aps


class LocalScanner:
    """Scans with the Cardputer's built-in Wi-Fi and Bluetooth LE radios."""

    def __init__(self, cfg, store, gps):
        self.cfg, self.store, self.gps = cfg, store, gps
        self.wifictl = None
        self.running = False
        self.want_wifi = self.want_ble = False
        self.status = ""
        self.wifi_scans = 0
        self.ble_seen = 0
        self._borrowed = False
        self._last_ble = {}

    def start(self, cmd, loop):
        if self.running:
            return
        self.want_wifi = cmd in ("wardriveall", "wardrive", "wardrive5g") or cmd not in (
            "btwardrive", "btflockwardrive", "sniffbt:type=airtag", "sniffskim", "sniffbt:type=flipper")
        self.want_ble = cmd not in ("wardrive", "wardrive5g")
        self.running = True
        self.status = "starting"
        self.store.log.model = "CardputerZero built-in radios"
        self.store.log.open()
        if self.want_wifi:
            threading.Thread(target=self._wifi_loop, daemon=True).start()
        if self.want_ble and loop is not None:
            asyncio.run_coroutine_threadsafe(self._ble(), loop)

    def stop(self):
        if not self.running:
            return
        self.running = False
        self.store.log.close()
        self.store.log.model = "Biscuit Pro"
        self.status = "stopped"

    def _wifi_loop(self):
        import subprocess
        iface = _wifi_iface()
        w = self.wifictl
        try:
            if w is not None and not w.is_on():
                self.status = "turning Wi-Fi on"
                self._borrowed = True
                w.borrow(timeout=15)
            while self.running:
                t0 = time.time()
                try:
                    r = subprocess.run(["sudo", "-n", WIFISCAN_HELPER, iface], capture_output=True,
                                       text=True, timeout=25)
                    if r.returncode != 0:
                        err = (r.stderr or r.stdout).strip()
                        if "busy" in err.lower():
                            self.status = "Wi-Fi busy, retrying"
                        elif "password" in err.lower() or "sudo" in err.lower() or "not found" in err.lower():
                            self.status = "can't scan Wi-Fi: run install.sh again"
                            time.sleep(10)
                        else:
                            self.status = "Wi-Fi scan: %s" % err[-40:]
                    else:
                        aps = parse_iw_scan(r.stdout)
                        fx = self.gps.snapshot()
                        for ap in aps:
                            self.store.add(ap, fx)
                        self.wifi_scans += 1
                        self.status = "scanning: %d networks in the last sweep" % len(aps)
                except Exception as e:  # noqa: BLE001
                    self.status = "Wi-Fi scan: %s" % str(e)[:40]
                while self.running and time.time() - t0 < 6:     # a sweep every ~6 s
                    time.sleep(0.25)
        finally:
            if self._borrowed and w is not None:
                w.give_back()
            self._borrowed = False

    async def _ble(self):
        try:
            from bleak import BleakScanner
        except ImportError:
            self.status = "bleak missing: run install.sh"
            return

        def seen(dev, adv):
            now = time.time()
            if now - self._last_ble.get(dev.address, 0) < 2:       # one update per device every 2 s
                return
            self._last_ble[dev.address] = now
            payload = ""
            md = getattr(adv, "manufacturer_data", None) or {}
            for cid, data in md.items():
                payload = ("%02X%02X" % (cid & 0xFF, cid >> 8)) + bytes(data).hex().upper()
                break
            rec = dict(kind="bt", name=(adv.local_name or dev.name or "").replace(",", " "),
                       mac=dev.address.upper(), rssi=int(adv.rssi if adv.rssi is not None else -100),
                       type="BLE", payload=payload, sf=0, node=None)
            self.store.add(rec, self.gps.snapshot())
            self.ble_seen += 1
        scanner = None
        try:
            scanner = BleakScanner(detection_callback=seen)
            await scanner.start()
            while self.running:
                await asyncio.sleep(0.5)
        except Exception as e:  # noqa: BLE001
            self.status = "Bluetooth scan: %s" % str(e)[:40]
            log_err("local BLE scan")
        finally:
            if scanner is not None:
                try:
                    await scanner.stop()
                except Exception:  # noqa: BLE001
                    pass


# ---------------------------------------------------------------- the Cardputer's own Wi-Fi
# Wi-Fi and Bluetooth share one radio chip and antenna on the CardputerZero. A busy Wi-Fi link
# can starve Bluetooth so badly that the Biscuit drops with "Connection Timeout". Gravy can
# switch Wi-Fi off while it runs (through /usr/local/sbin/gravy-wifi, allowed via sudoers),
# turn it back on just for uploads, and put it back the way it was when you quit.
WIFI_HELPER = "/usr/local/sbin/gravy-wifi"
WIFI_MODES = ["auto", "off", "on"]
WIFI_LABEL = {"auto": "Auto", "off": "Off in Gravy", "on": "Keep on"}


class WifiControl:
    def __init__(self, cfg):
        self.cfg = cfg
        self.lock = threading.Lock()
        self.was_on = self.is_on()          # how it was when Gravy started
        self.we_turned_off = False
        self.need = 0                       # uploads etc. that need Wi-Fi right now
        self.msg = ""

    @property
    def mode(self):
        m = self.cfg.get("wifi_mode", "auto")
        return m if m in WIFI_MODES else "auto"

    @staticmethod
    def is_on():
        for d in glob.glob("/sys/class/rfkill/rfkill*"):
            try:
                with open(d + "/type") as f:
                    if f.read().strip() != "wlan":
                        continue
                with open(d + "/soft") as f:
                    soft = f.read().strip() == "1"
                with open(d + "/hard") as f:
                    hard = f.read().strip() == "1"
                return not (soft or hard)
            except OSError:
                continue
        return True

    def _set(self, on):
        import subprocess
        try:
            r = subprocess.run(["sudo", "-n", WIFI_HELPER, "on" if on else "off"],
                               capture_output=True, text=True, timeout=15)
            if r.returncode != 0:
                self.msg = "can't switch Wi-Fi: run install.sh again"
                return False
            self.msg = ""
            return True
        except Exception as e:  # noqa: BLE001
            self.msg = "Wi-Fi switch: %s" % str(e)[:30]
            return False

    def off_for_biscuit(self, why=""):
        """Turn Wi-Fi off so Bluetooth gets the radio (unless the setting says keep it on)."""
        with self.lock:
            if self.mode == "on" or self.need or not self.is_on():
                return False
            if self._set(False):
                self.we_turned_off = True
                sys.stderr.write("[%s] wifi: off so Bluetooth can reach the Biscuit %s\n"
                                 % (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), why))
                return True
        return False

    def apply_mode(self):
        """Called at start and when the setting changes."""
        if self.mode == "off":
            self.off_for_biscuit("(setting)")
        elif self.mode == "on" and self.we_turned_off and not self.is_on():
            with self.lock:
                if self._set(True):
                    self.we_turned_off = False

    def borrow(self, timeout=30):
        """Turn Wi-Fi on for a job (like uploading). Returns once it has an address, or times out."""
        with self.lock:
            self.need += 1
            if self.is_on():
                return True
            if not self._set(True):
                return False
        end = time.time() + timeout
        while time.time() < end:
            if self._has_route():
                return True
            time.sleep(1)
        return self._has_route()

    def give_back(self):
        with self.lock:
            self.need = max(0, self.need - 1)
            if self.need == 0 and self.we_turned_off and self.mode != "on":
                self._set(False)

    @staticmethod
    def online_without_wifi():
        """True if another connection (Ethernet, USB) already has a default route."""
        try:
            with open("/proc/net/route") as f:
                for ln in f.readlines()[1:]:
                    p = ln.split()
                    if len(p) > 1 and p[1] == "00000000" and not p[0].startswith("wl"):
                        return True
        except OSError:
            pass
        return False

    @staticmethod
    def _has_route():
        try:
            with open("/proc/net/route") as f:
                return any(ln.split()[0] == "wlan0" and ln.split()[1] == "00000000" for ln in f.readlines()[1:])
        except (OSError, IndexError):
            return False

    def restore(self):
        """Quitting: put Wi-Fi back the way it was."""
        with self.lock:
            if self.we_turned_off and self.was_on and not self.is_on():
                self._set(True)
            self.we_turned_off = False


# ---------------------------------------------------------------- uploads (WiGLE + WDGWars)
SITES = {"wigle": "WiGLE", "wdgwars": "WDGWars"}


class Uploader:
    """Sends finished WiGLE-format logs to WiGLE and WDGWars.

    WiGLE:   POST https://api.wigle.net/api/v2/file/upload  (Basic auth: API name + token)
    WDGWars: POST https://wdgwars.pl/api/upload-csv         (header X-API-Key)
    Both take multipart/form-data with the log in the field "file"."""

    WIGLE_URL = "https://api.wigle.net/api/v2/file/upload"
    WDG_URL = "https://wdgwars.pl/api/upload-csv"

    def __init__(self, cfg, store, adsb=None):
        self.cfg = cfg
        self.store = store
        self.adsb = adsb
        self.busy = False
        self.status = ""
        self.results = []           # (filename, site, ok, message)
        self.db_path = os.path.join(CONFIG_DIR, "uploads.json")
        try:
            with open(self.db_path) as f:
                self.db = json.load(f)
        except (OSError, ValueError):
            self.db = {}

    def _save_db(self):
        try:
            os.makedirs(CONFIG_DIR, exist_ok=True)
            with open(self.db_path, "w") as f:
                json.dump(self.db, f, indent=1)
        except OSError:
            pass

    def sites_ready(self):
        out = []
        if self.cfg.get("wigle_api_name") and self.cfg.get("wigle_api_token"):
            out.append("wigle")
        if self.cfg.get("wdgwars_key"):
            out.append("wdgwars")
        return out

    def files(self):
        d = os.path.expanduser(self.cfg.get("log_dir", "~/wardrive"))
        try:
            names = [n for n in os.listdir(d) if n.endswith(".wiglecsv") or
                     (n.startswith("adsb-") and n.endswith(".json"))]
        except OSError:
            return []
        stamp = lambda n: n.split("-", 1)[1][:15]
        names.sort(key=stamp, reverse=True)
        active = {os.path.basename(self.store.log.path) if self.store.log.f else "",
                  os.path.basename(self.adsb.log_path) if self.adsb and self.adsb.log_path else ""}
        out = []
        for n in names:
            path = os.path.join(d, n)
            adsb = n.startswith("adsb-")
            try:
                if adsb:
                    with open(path) as f:
                        rows = len(json.load(f))
                else:
                    with open(path) as f:
                        rows = max(0, sum(1 for _ in f) - 2)
            except (OSError, ValueError):
                rows = 0
            out.append(dict(name=n, path=path, rows=rows, active=(n in active), adsb=adsb,
                            done=self.db.get(n, {})))
        return out

    @staticmethod
    def _multipart(path, fields):
        import uuid
        boundary = "----gravy" + uuid.uuid4().hex
        parts = []
        for k, v in fields.items():
            parts.append(("--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\n"
                          % (boundary, k, v)).encode())
        with open(path, "rb") as f:
            data = f.read()
        name = os.path.basename(path).replace(".wiglecsv", ".csv")
        parts.append(("--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\n"
                      "Content-Type: text/csv\r\n\r\n" % (boundary, name)).encode() + data + b"\r\n")
        parts.append(("--%s--\r\n" % boundary).encode())
        return b"".join(parts), "multipart/form-data; boundary=" + boundary

    WDG_SIGNED = ["https://wdgwars.pl/endpoint/upload/", "https://wdgwars.pl/api/upload/"]

    def _signed_body(self, payload):
        """WDGWars signed JSON envelope: base64 data + nonce + HMAC-SHA256(key, nonce + data)."""
        import base64
        import hashlib
        import hmac
        data = base64.b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode()
        nonce = os.urandom(8).hex()
        sig = hmac.new(self.cfg["wdgwars_key"].encode(), (nonce + data).encode(), hashlib.sha256).hexdigest()
        return json.dumps({"data": data, "nonce": nonce, "sig": sig}).encode()

    def _post(self, site, path):
        import base64
        import urllib.error
        import urllib.request
        if path.endswith(".json"):                      # ADS-B aircraft -> WDGWars signed upload
            with open(path) as f:
                recs = json.load(f)
            body = self._signed_body({"networks": [], "aircraft": recs, "meshcore_nodes": []})
            headers = {"X-API-Key": self.cfg["wdgwars_key"], "Content-Type": "application/json",
                       "Accept": "application/json", "User-Agent": "Gravy/%s (CardputerZero)" % APP_VERSION}
            last = (False, "no response")
            for url in self.WDG_SIGNED:
                req = urllib.request.Request(url, data=body, headers=headers, method="POST")
                try:
                    with urllib.request.urlopen(req, timeout=60) as r:
                        txt, code = r.read().decode("utf-8", "replace"), r.status
                except urllib.error.HTTPError as e:
                    txt, code = e.read().decode("utf-8", "replace"), e.code
                except Exception as e:  # noqa: BLE001
                    return False, "network: %s" % str(getattr(e, "reason", e))[:40]
                if code in (401, 403) and "key" in txt.lower():
                    return False, "key rejected - check it (K)"
                try:
                    j = json.loads(txt)
                except ValueError:
                    j = None
                if 200 <= code < 300 and isinstance(j, dict) and j.get("ok", True):
                    return True, "%s new, %s known" % (j.get("aircraft_imported", "?"),
                                                      j.get("aircraft_already_seen", "?"))
                last = (False, (str(j.get("error")) if isinstance(j, dict) and j.get("error")
                                else "HTTP %d" % code)[:48])
                if code not in (403, 404, 405) and code < 500:
                    break                              # a real answer; don't try the other URL
            return last
        if site == "wigle":
            body, ctype = self._multipart(path, {"donate": "false"})
            tok = base64.b64encode(("%s:%s" % (self.cfg["wigle_api_name"],
                                               self.cfg["wigle_api_token"])).encode()).decode()
            headers = {"Authorization": "Basic " + tok}
            url = self.WIGLE_URL
        else:
            body, ctype = self._multipart(path, {})
            headers = {"X-API-Key": self.cfg["wdgwars_key"]}
            url = self.WDG_URL
        headers.update({"Content-Type": ctype, "Accept": "application/json",
                        "User-Agent": "Gravy/%s (CardputerZero)" % APP_VERSION})
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                txt = r.read().decode("utf-8", "replace")
                code = r.status
        except urllib.error.HTTPError as e:
            txt = e.read().decode("utf-8", "replace")
            code = e.code
        except Exception as e:  # noqa: BLE001  (no Wi-Fi, DNS, timeout...)
            return False, "network: %s" % str(getattr(e, "reason", e))[:40]
        ok = 200 <= code < 300
        msg = "HTTP %d" % code
        try:
            j = json.loads(txt)
            if isinstance(j, dict):
                if j.get("success") is False or j.get("error"):
                    ok = False
                msg = str(j.get("message") or j.get("error") or j.get("status") or msg)
        except ValueError:
            if txt.strip():
                msg = txt.strip().splitlines()[0]
        if code in (401, 403):
            msg = "key rejected - check it (K)"
        return ok, msg[:48]

    def upload_pending(self, only=None):
        if self.busy:
            return
        sites = [x for x in self.sites_ready() if only in (None, x)]
        if not sites:
            self.status = "Add your keys first: press K"
            return
        self.busy = True
        self.results = []

        def work():
            sent = 0
            wifi = getattr(self, "wifi", None)
            borrowed = False
            try:
                if wifi is not None and not wifi.is_on() and not WifiControl.online_without_wifi():
                    self.status = "Turning Wi-Fi on for the upload..."
                    borrowed = True
                    if not wifi.borrow():
                        self.status = "Wi-Fi didn't connect - try again"
                        return
                if self.adsb:
                    self.adsb.rotate()
                for f in self.files():
                    if f["active"] or f["rows"] == 0:
                        continue
                    for site in sites:
                        if site in f["done"] or (f.get("adsb") and site != "wdgwars"):
                            continue
                        self.status = "Sending %s to %s..." % (f["name"].split("-", 1)[-1][:13], SITES[site])
                        ok, msg = self._post(site, f["path"])
                        self.results.append((f["name"], site, ok, msg))
                        if ok:
                            self.db.setdefault(f["name"], {})[site] = int(time.time())
                            self._save_db()
                            sent += 1
                self.status = "Done: %d upload%s, %d failed" % (
                    sent, "" if sent == 1 else "s", sum(1 for r in self.results if not r[2]))
                if not self.results:
                    self.status = "Nothing new to upload"
            finally:
                if borrowed:
                    wifi.give_back()
                self.busy = False
        threading.Thread(target=work, daemon=True).start()


# ---------------------------------------------------------------- sound (radar clicks)
SOUND_CATS = [
    ("wifi", "New WiFi"), ("bt", "New Bluetooth"), ("node", "Node find"), ("plane", "New aircraft"),
    ("notable", "Notable device"), ("police", "Police / followed"), ("flock", "Flock camera"),
    ("storm", "Weather warning"), ("msg", "LoRa message"), ("tick", "Hunt clicks"),
]
VOICES = ["Drop", "Marimba", "Bell", "Pluck", "Soft click", "Off"]
DEFAULT_SOUNDS = {
    "wifi": dict(voice="Drop", vol=35), "bt": dict(voice="Marimba", vol=30),
    "node": dict(voice="Pluck", vol=30), "plane": dict(voice="Bell", vol=30),
    "notable": dict(voice="Marimba", vol=55), "police": dict(voice="Bell", vol=80),
    "flock": dict(voice="Bell", vol=70), "storm": dict(voice="Bell", vol=85),
    "msg": dict(voice="Marimba", vol=60), "tick": dict(voice="Soft click", vol=45),
}
# Notes (Hz) on a C-major pentatonic scale, so everything sounds good together.
_C4, _D4, _E4, _G4, _A4 = 261.6, 293.7, 329.6, 392.0, 440.0
_C5, _D5, _E5, _G5, _A5 = 523.3, 587.3, 659.3, 784.0, 880.0
SOUND_PHRASES = {          # (note Hz, start seconds) per category
    "wifi": [(_E5, 0)], "bt": [(_C5, 0)], "node": [(_G5, 0)], "plane": [(_A4, 0), (_E5, 0.16)],
    "notable": [(_G4, 0), (_D5, 0.14)], "police": [(_A5, 0), (_E5, 0.22), (_C5, 0.44), (_A4, 0.66)],
    "flock": [(_D5, 0), (_A4, 0.25)], "storm": [(_E5, 0), (_C5, 0.35), (_A4, 0.70), (_E5, 1.4), (_C5, 1.75), (_A4, 2.1)],
    "msg": [(_C5, 0), (_E5, 0.12), (_G5, 0.24)], "tick": [(_G5, 0)],
}


class Sound:
    """Soft, rounded tones on the CardputerZero speaker (played with ALSA's aplay).

    Every category (new WiFi, Bluetooth, aircraft, police, weather...) has its own
    voice and volume in config.json "sounds", plus a master "master_volume"."""

    RATE = 22050

    def __init__(self, cfg):
        self.cfg = cfg
        self.q = queue.Queue(maxsize=8)
        self.ok = bool(self._which("aplay"))
        self.cache = {}
        self.last = 0.0
        if self.ok:
            threading.Thread(target=self._run, daemon=True).start()

    @staticmethod
    def _which(cmd):
        for d in os.environ.get("PATH", "/usr/bin:/bin").split(":"):
            if os.access(os.path.join(d, cmd), os.X_OK):
                return os.path.join(d, cmd)
        return ""

    # ---- settings
    def setting(self, cat):
        st = dict(DEFAULT_SOUNDS.get(cat, dict(voice="Drop", vol=40)))
        st.update(self.cfg.get("sounds", {}).get(cat, {}))
        if st.get("voice") not in VOICES:
            st["voice"] = "Drop"
        st["vol"] = max(0, min(100, int(st.get("vol", 40))))
        return st

    def set(self, cat, **kw):
        cur = self.setting(cat)
        cur.update(kw)
        self.cfg.setdefault("sounds", {})[cat] = dict(voice=cur["voice"], vol=cur["vol"])
        save_config(self.cfg)

    # ---- synthesis
    @classmethod
    def _note(cls, voice, f):
        import numpy as np
        R = cls.RATE
        dur = {"Drop": 0.32, "Marimba": 0.55, "Bell": 1.4, "Pluck": 0.6, "Soft click": 0.05}[voice]
        t = np.arange(int(R * dur)) / R
        att = np.minimum(1.0, t / (0.004 if voice == "Soft click" else 0.012))   # gentle onset
        if voice == "Drop":                    # water drop: sine that glides up slightly, quick soft fade
            ph = 2 * np.pi * np.cumsum(f * (1 + 0.25 * np.exp(-t * 30)) / R)
            y = np.sin(ph) * np.exp(-t * 13)
        elif voice == "Marimba":               # warm wood: fundamental + a quiet 4th harmonic
            y = (np.sin(2 * np.pi * f * t) * np.exp(-t * 7) +
                 0.18 * np.sin(2 * np.pi * f * 4 * t) * np.exp(-t * 22))
        elif voice == "Bell":                  # soft bell: inharmonic partials, long ring
            y = (np.sin(2 * np.pi * f * t) * np.exp(-t * 2.6) +
                 0.28 * np.sin(2 * np.pi * f * 2.76 * t) * np.exp(-t * 4.5) +
                 0.08 * np.sin(2 * np.pi * f * 5.4 * t) * np.exp(-t * 7))
        elif voice == "Pluck":                 # plucked string (Karplus-Strong), naturally mellow
            n = max(2, int(R / f))
            rng = np.random.default_rng(int(f))
            buf = rng.uniform(-1, 1, n)
            out = np.empty(len(t))
            for i in range(len(t)):
                out[i] = buf[i % n]
                buf[i % n] = 0.497 * (buf[i % n] + buf[(i + 1) % n])
            y = out * np.exp(-t * 3)
        else:                                  # soft click: a tiny rounded tap
            y = np.sin(2 * np.pi * 1400 * t) * np.hanning(len(t))
        return y * att

    @classmethod
    def synth(cls, cat, voice, vol, master=70):
        """Render a category's phrase to 16-bit mono WAV bytes."""
        import numpy as np
        R = cls.RATE
        if voice == "Off" or vol <= 0 or master <= 0:
            return b""
        phrase = SOUND_PHRASES.get(cat, [(_E5, 0)])
        if cat == "tick":
            phrase = [(_G5, 0)]
        notes = [(cls._note(voice, f), st) for f, st in phrase]
        total = max(int(st * R) + len(n) for n, st in notes) + int(0.25 * R)
        y = np.zeros(total)
        for n, st in notes:
            i = int(st * R)
            y[i:i + len(n)] += n
        # round it out: gentle low-pass, then a soft short echo for space
        a = 0.35
        lp = np.empty_like(y)
        acc = 0.0
        for i, v in enumerate(y):
            acc += a * (v - acc)
            lp[i] = acc
        y = lp
        if cat != "tick":
            d = int(0.09 * R)
            echo = np.zeros_like(y)
            echo[d:] = y[:-d] * 0.22
            y = y + echo
        peak = np.max(np.abs(y)) or 1.0
        gain = (vol / 100.0) * (master / 100.0) * 0.55       # never harsh, even at 100 %
        pcm = (y / peak * gain * 32767).astype("<i2").tobytes()
        import struct
        hdr = b"RIFF" + struct.pack("<I", 36 + len(pcm)) + b"WAVEfmt " + struct.pack(
            "<IHHIIHH", 16, 1, 1, R, R * 2, 2, 16) + b"data" + struct.pack("<I", len(pcm))
        return hdr + pcm

    def clip(self, cat):
        st = self.setting(cat)
        master = int(self.cfg.get("master_volume", 70))
        key = (cat, st["voice"], st["vol"], master)
        if key not in self.cache:
            self.cache[key] = self.synth(cat, st["voice"], st["vol"], master)
        return self.cache[key]

    def play(self, kind, force=False):
        if not self.ok or (not self.cfg.get("sound", True) and not force):
            return
        if kind not in DEFAULT_SOUNDS:
            return
        now = time.time()
        if kind in ("wifi", "bt", "node", "plane") and now - self.last < 0.12:   # no rapid-fire bursts
            return
        self.last = now
        try:
            self.q.put_nowait(kind)
        except queue.Full:
            pass

    def _run(self):
        import subprocess
        while True:
            kind = self.q.get()
            data = self.clip(kind)
            if not data:
                continue
            try:
                subprocess.run(["aplay", "-q", "-"], input=data, timeout=5,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception:  # noqa: BLE001
                pass


# ---------------------------------------------------------------- display
def find_fb():
    if os.path.exists("/dev/fb_lcd"):
        return "/dev/fb_lcd"
    try:
        with open("/proc/fb") as f:
            for ln in f:
                num, _, name = ln.strip().partition(" ")
                n = name.lower()
                if any(w in n for w in ("st7789", "fbtft", "mipi", "dbi")):
                    return "/dev/fb%s" % num
    except OSError:
        pass
    return "/dev/fb0"


def _backlights():
    return glob.glob("/sys/class/backlight/*")


def backlight_max():
    """Highest brightness the screen supports (1 means it can only be on or off)."""
    for d in _backlights():
        try:
            with open(d + "/max_brightness") as f:
                return max(1, int(f.read().strip() or 1))
        except (OSError, ValueError):
            continue
    return 0


def set_backlight(pct):
    """Set the screen to pct percent (0 = off). Only writes when it changes, so it's cheap to repeat."""
    for d in _backlights():
        try:
            try:
                with open(d + "/max_brightness") as f:
                    mx = max(1, int(f.read().strip() or 1))
            except (OSError, ValueError):
                mx = 1
            want = 0 if pct <= 0 else max(1, round(mx * pct / 100.0))
            with open(d + "/brightness") as f:
                cur = int(f.read().strip() or 0)
            if cur != want:
                with open(d + "/brightness", "w") as f:
                    f.write(str(want))
        except (OSError, ValueError):
            pass


def backlight_on():
    """The launcher can leave the backlight at 0 (screen dark) - turn it back up."""
    set_backlight(100)


def battery_state():
    """(percent, charging) for the Cardputer's own battery, or (None, False) if Linux can't see one."""
    for d in glob.glob("/sys/class/power_supply/*"):
        try:
            with open(d + "/type") as f:
                if f.read().strip().lower() != "battery":
                    continue
            with open(d + "/capacity") as f:
                pct = max(0, min(100, int(f.read().strip())))
            charging = False
            try:
                with open(d + "/status") as f:
                    charging = f.read().strip().lower() in ("charging", "full")
            except OSError:
                pass
            return pct, charging
        except (OSError, ValueError):
            continue
    return None, False


def battery_details():
    """Live readings from the battery gauge (the CardputerZero has a bq27220): current in mA,
    voltage in V, minutes to empty/full. Missing values are None."""
    out = dict(ma=None, volts=None, to_empty=None, to_full=None, status="")
    for d in glob.glob("/sys/class/power_supply/*"):
        try:
            with open(d + "/type") as f:
                if f.read().strip().lower() != "battery":
                    continue
        except OSError:
            continue

        def rd(name):
            try:
                with open(os.path.join(d, name)) as f:
                    return int(f.read().strip())
            except (OSError, ValueError):
                return None
        cur = rd("current_now")                 # microamps
        vol = rd("voltage_now")                 # microvolts
        out["ma"] = abs(cur) / 1000.0 if cur is not None else None
        out["volts"] = vol / 1e6 if vol is not None else None
        for key, names in (("to_empty", ("time_to_empty_now", "time_to_empty_avg")),
                           ("to_full", ("time_to_full_now", "time_to_full_avg"))):
            for n in names:
                v = rd(n)
                if v:
                    out[key] = v // 60          # seconds -> minutes
                    break
        try:
            with open(d + "/status") as f:
                out["status"] = f.read().strip()
        except OSError:
            pass
        return out
    return None


def battery_percent():
    """The Cardputer's own battery, if Linux can see it (None if not)."""
    for d in glob.glob("/sys/class/power_supply/*"):
        try:
            with open(d + "/type") as f:
                if f.read().strip().lower() != "battery":
                    continue
            with open(d + "/capacity") as f:
                return int(f.read().strip())
        except (OSError, ValueError):
            continue
    return None


class FrameBuffer:
    def __init__(self, dev):
        self.dev = dev
        real = os.path.realpath(dev)
        base = "/sys/class/graphics/" + os.path.basename(real)

        def rd(n, d):
            try:
                with open(os.path.join(base, n)) as f:
                    return f.read().strip()
            except OSError:
                return d
        self.bpp = int(rd("bits_per_pixel", "16"))
        vw, vh = (int(x) for x in rd("virtual_size", "%d,%d" % (W, H)).split(","))
        self.w, self.h = vw, vh
        self.stride = int(rd("stride", str(vw * self.bpp // 8)))
        self.rotate = (vw, vh) == (H, W)
        self.fd = open(dev, "r+b", buffering=0)

    def show(self, img):
        import numpy as np
        if self.rotate:
            img = img.transpose(Image.Transpose.ROTATE_90)
        if img.size != (self.w, self.h):
            canvas = Image.new("RGB", (self.w, self.h))
            canvas.paste(img, (0, 0))
            img = canvas
        a = np.asarray(img, dtype=np.uint16)
        if self.bpp == 16:
            px = ((a[..., 0] >> 3) << 11) | ((a[..., 1] >> 2) << 5) | (a[..., 2] >> 3)
            row = px.astype("<u2").tobytes()
            bpr = self.w * 2
        else:
            b = np.asarray(img.convert("RGBA"), dtype=np.uint8)[..., [2, 1, 0, 3]]
            row = b.tobytes()
            bpr = self.w * 4
        self.fd.seek(0)
        if self.stride == bpr:
            self.fd.write(row)
        else:
            for y in range(self.h):
                self.fd.seek(y * self.stride)
                self.fd.write(row[y * bpr:(y + 1) * bpr])

    def clear(self):
        try:
            self.show(Image.new("RGB", (W, H)))
            self.fd.close()
        except OSError:
            pass


def font(size, bold=False, mono=False):
    if mono:
        names = ["DejaVuSansMono-Bold.ttf" if bold else "DejaVuSansMono.ttf"]
    else:
        names = ["DejaVuSansCondensed-Bold.ttf" if bold else "DejaVuSansCondensed.ttf",
                 "DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf"]
    for n in names:
        for d in ("/usr/share/fonts/truetype/dejavu", "/usr/share/fonts/dejavu"):
            p = os.path.join(d, n)
            if os.path.exists(p):
                return ImageFont.truetype(p, size)
    return ImageFont.load_default()


# ---------------------------------------------------------------- themes
THEMES = {
    "gravy": dict(  # dark with biscuit gold
        BG=(14, 15, 20), PANEL=(28, 30, 38), TXT=(225, 225, 230), DIM=(130, 133, 145),
        ACC=(232, 170, 80), GOOD=(90, 200, 120), WARN=(235, 190, 60), BAD=(230, 80, 80),
        BLUE=(90, 160, 240), NODEC=(190, 120, 240), STRIPE=(20, 21, 28), OFF=(55, 57, 66),
        SEL=(60, 48, 28), ALERT_FG=(255, 255, 255), LINE=None, MONO=False, LABEL="Gravy"),
    "light": dict(  # cream paper for daytime
        BG=(246, 242, 233), PANEL=(226, 219, 204), TXT=(32, 30, 34), DIM=(112, 104, 94),
        ACC=(170, 98, 14), GOOD=(28, 132, 64), WARN=(176, 112, 0), BAD=(196, 36, 36),
        BLUE=(26, 94, 196), NODEC=(126, 54, 186), STRIPE=(238, 233, 222), OFF=(205, 198, 186),
        SEL=(242, 214, 164), ALERT_FG=(255, 255, 255), LINE=None, MONO=False, LABEL="Light"),
    "night": dict(  # all red, keeps your night vision while driving
        BG=(0, 0, 0), PANEL=(26, 4, 3), TXT=(225, 64, 48), DIM=(122, 30, 24),
        ACC=(255, 96, 60), GOOD=(205, 74, 52), WARN=(235, 112, 60), BAD=(255, 36, 36),
        BLUE=(184, 54, 42), NODEC=(205, 62, 92), STRIPE=(10, 0, 0), OFF=(52, 12, 10),
        SEL=(64, 10, 8), ALERT_FG=(0, 0, 0), LINE=None, MONO=False, LABEL="Night"),
    "matrix": dict(  # green phosphor, monospace, code rain
        BG=(0, 0, 0), PANEL=(0, 20, 6), TXT=(120, 255, 140), DIM=(28, 140, 58),
        ACC=(190, 255, 190), GOOD=(60, 255, 100), WARN=(210, 255, 90), BAD=(0, 255, 70),
        BLUE=(0, 205, 95), NODEC=(150, 255, 205), STRIPE=(0, 9, 3), OFF=(0, 48, 14),
        SEL=(0, 62, 22), ALERT_FG=(0, 0, 0), LINE=(0, 120, 40), MONO=True, LABEL="Matrix"),
    "cyberpunk": dict(  # neon on midnight purple
        BG=(12, 6, 24), PANEL=(32, 12, 54), TXT=(242, 232, 255), DIM=(146, 112, 186),
        ACC=(255, 232, 0), GOOD=(0, 255, 204), WARN=(255, 150, 0), BAD=(255, 36, 140),
        BLUE=(0, 222, 255), NODEC=(255, 64, 224), STRIPE=(20, 10, 38), OFF=(62, 32, 92),
        SEL=(84, 20, 92), ALERT_FG=(12, 6, 24), LINE=(255, 36, 140), MONO=False,
        LABEL="Cyberpunk"),
}
THEMES["hacker"] = dict(  # black terminal, green phosphor, code rain behind everything
    BG=(0, 0, 0), PANEL=(0, 16, 6), TXT=(175, 255, 185), DIM=(40, 150, 72),
    ACC=(0, 255, 120), GOOD=(0, 255, 110), WARN=(220, 255, 70), BAD=(255, 70, 70),
    BLUE=(0, 210, 255), NODEC=(205, 130, 255), STRIPE=(0, 9, 3), OFF=(0, 52, 20),
    SEL=(0, 74, 32), ALERT_FG=(0, 0, 0), LINE=(0, 170, 70), MONO=True, LABEL="Hacker",
    HACKER=True, RAIN=True, RAIN_RGB=(0, 255, 90), RAIN_LEVEL=0.24)
THEMES["matrix"].update(RAIN=True, RAIN_RGB=(60, 255, 110), RAIN_LEVEL=0.26)
TEXT_SIZES = {"normal": (0, 0, "Normal"), "large": (2, 3, "Large"), "xl": (4, 6, "Extra large")}
THEME_ORDER = ["hacker", "gravy", "light", "night", "matrix", "cyberpunk"]
THEME = THEMES["gravy"]


def apply_theme(name):
    global THEME
    THEME = THEMES.get(name, THEMES["gravy"])
    globals().update({k: v for k, v in THEME.items() if k.isupper()})


apply_theme("gravy")


SPLASH_LEN = 3.9      # seconds; any key skips it


# ---------------------------------------------------------------- map: roads from OpenStreetMap data
# OpenStreetMap's tile servers don't allow saving map pictures for offline use, so Gravy downloads the
# road *data* for your area once (from the Overpass API, which allows modest one-off queries) and draws
# the roads itself. Map data © OpenStreetMap contributors, ODbL.
OVERPASS_URLS = ["https://maps.mail.ru/osm/tools/overpass/api/interpreter",   # fastest from the Cardputer
                 "https://overpass-api.de/api/interpreter",
                 "https://overpass.kumi.systems/api/interpreter"]
ROAD_RANK = {"motorway": 0, "trunk": 0, "motorway_link": 1, "trunk_link": 1, "primary": 1, "primary_link": 2,
             "secondary": 2, "secondary_link": 3, "tertiary": 3, "tertiary_link": 3, "unclassified": 4,
             "residential": 4, "living_street": 4, "track": 5}
MAP_ZOOMS = [2, 4, 8, 16, 32, 64, 128, 256]          # meters per pixel
MAP_LAYERS = ["Everything", "Mesh nodes", "Biscuit finds", "Roads only"]
M_PER_DEG_LAT = 110540.0
M_PER_DEG_LON = 111320.0


class RoadMap:
    """Roads + town names for one area, kept in ~/.config/gravy/roads.json."""

    def __init__(self):
        self.path = os.path.join(CONFIG_DIR, "roads.json")
        self.lock = threading.Lock()
        self.ways = []          # [(rank, lats, lons, (s, w, n, e), label)]
        self.places = []        # [(name, lat, lon, kind)]
        self.info = {}
        self.status = ""        # download progress / result
        self.busy = False
        self.load()

    # ---- storage
    def load(self):
        try:
            with open(self.path) as f:
                data = json.load(f)
        except (OSError, ValueError):
            return
        from array import array
        ways = []
        for rank, lats, lons, label in data.get("ways", []):
            # float32 arrays: a quarter of the memory of Python lists, still ~1 m precise
            ways.append((rank, array("f", lats), array("f", lons),
                         (min(lats), min(lons), max(lats), max(lons)), label))
        places = [tuple(p) for p in data.get("places", [])]
        info = data.get("info", {})
        data = None
        with self.lock:
            self.ways = ways
            self.places = places
            self.info = info

    def delete(self):
        try:
            os.remove(self.path)
        except OSError:
            pass
        with self.lock:
            self.ways, self.places, self.info = [], [], {}

    def has_data(self):
        return bool(self.ways)

    # ---- download
    def download(self, lat, lon, radius_km, wifi=None):
        """Fetch roads within radius_km of (lat, lon). Runs in its own thread; progress in .status."""
        if self.busy:
            return
        self.busy = True
        threading.Thread(target=self._download, args=(lat, lon, radius_km, wifi), daemon=True).start()

    def _fetch(self, q, label):
        """POST one query. Overpass answers 406 unless the request has a clear app name, a Referer and a
        broad Accept, and it queues requests when busy (40 s waits are normal), so fewer, bigger requests."""
        import urllib.error
        import urllib.parse
        import urllib.request
        body = urllib.parse.urlencode({"data": q}).encode()
        headers = {"User-Agent": "Gravy-CardputerZero/%s (personal wardriving app)" % APP_VERSION,
                   "Accept": "*/*", "Referer": "http://localhost/gravy",
                   "Content-Type": "application/x-www-form-urlencoded"}
        err = ""
        for url in OVERPASS_URLS:
            for attempt in range(2):
                self.status = "%s: waiting for Overpass (it can take a minute)..." % label
                try:
                    req = urllib.request.Request(url, data=body, headers=headers)
                    tmp = self.path + ".part"
                    with urllib.request.urlopen(req, timeout=90) as r, open(tmp, "wb") as out:
                        got = 0
                        while True:                       # straight to a file: no big lump in memory
                            c = r.read(65536)
                            if not c:
                                break
                            out.write(c)
                            got += len(c)
                            self.status = "%s: %d KB..." % (label, got // 1024)
                    return tmp
                except urllib.error.HTTPError as ex:
                    err = "HTTP %d" % ex.code
                    if ex.code in (429, 504) and attempt == 0:
                        self.status = "%s: Overpass is busy, waiting..." % label
                        time.sleep(20)
                        continue
                    break                                 # 406 / other: try the next server
                except Exception as ex:  # noqa: BLE001
                    err = str(ex)[:40]
                    break
        raise RuntimeError("Overpass didn't answer (%s) - try again later" % err)

    def _download(self, lat, lon, radius_km, wifi):
        """5 miles = one request, 10 miles = a 2x2 grid, 20 miles = the 10-mile grid plus main roads only
        out to 20. Dirt tracks are skipped (they're most of the data out in the country)."""
        borrowed = False
        try:
            if wifi is not None and not wifi.is_on() and not WifiControl.online_without_wifi():
                self.status = "Turning Wi-Fi on..."
                borrowed = True
                if not wifi.borrow():
                    self.status = "Wi-Fi didn't connect - try again"
                    return
            kx = M_PER_DEG_LON * max(0.2, math.cos(math.radians(lat)))

            def box(r_km):
                dl, dn = r_km * 1000 / M_PER_DEG_LAT, r_km * 1000 / kx
                return lat - dl, lon - dn, lat + dl, lon + dn
            streets = "|".join(sorted(k for k, v in ROAD_RANK.items() if v <= 4))
            major = "|".join(sorted(k for k, v in ROAD_RANK.items() if v <= 3))
            inner = min(radius_km, 16.1)
            s, w, n, e = box(inner)
            grid = 1 if inner <= 8.5 else 2
            jobs = []
            for i in range(grid):
                for j in range(grid):
                    jobs.append(((s + (n - s) * i / grid, w + (e - w) * j / grid,
                                  s + (n - s) * (i + 1) / grid, w + (e - w) * (j + 1) / grid), streets))
            if radius_km > inner + 0.5:
                jobs.append((box(radius_km), major))
            ways, seen, places = [], set(), {}
            for k, (bb, classes) in enumerate(jobs):
                label = "Roads %d of %d" % (k + 1, len(jobs))
                bbs = "%.5f,%.5f,%.5f,%.5f" % bb
                q = ('[out:json][timeout:170];way["highway"~"^(%s)$"](%s);out geom qt;'
                     'node["place"~"^(city|town|village|hamlet|suburb)$"](%s);out qt;' % (classes, bbs, bbs))
                fpath = self._fetch(q, label)
                self.status = "%s: reading..." % label
                part = self._parse(self._elements(fpath))
                try:
                    os.remove(fpath)
                except OSError:
                    pass
                for wid, wy in zip(part["ids"], part["ways"]):
                    if wid not in seen:
                        seen.add(wid)
                        ways.append(wy)
                for p in part["places"]:
                    places[p[0]] = p
                part = None
                if k + 1 < len(jobs):
                    time.sleep(2)                             # be gentle with the free service
            self.status = "Saving..."
            data = dict(ways=ways, places=list(places.values()))
            data["info"] = dict(lat=lat, lon=lon, radius_km=radius_km, t=time.time(),
                                roads=len(ways), places=len(places))
            tmp = self.path + ".tmp"
            with open(tmp, "w") as f:
                json.dump(data, f, separators=(",", ":"))
            os.replace(tmp, self.path)
            data = ways = None
            self.load()
            self.status = "Saved %d roads and %d towns" % (len(self.ways), len(self.places))
        except Exception as ex:  # noqa: BLE001
            self.status = "Download failed: %s" % str(ex)[:60]
            log_err("map download")
        finally:
            if borrowed:
                wifi.give_back()
            self.busy = False

    @staticmethod
    def _elements(path):
        """Read an Overpass JSON answer one element at a time. Overpass prints each element as its own
        block: a line that is just '{' and a closing line starting with '}' (both at the left edge).
        The file's own opening '{' is the same shape, so a new '{' simply restarts the block. If no
        elements turn up that way, fall back to reading the whole file."""
        block, found = None, False
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.rstrip() == "{":
                    block = [line]
                    continue
                if block is None:
                    continue
                block.append(line)
                if line.startswith("}"):
                    txt = "".join(block).rstrip().rstrip(",")
                    block = None
                    try:
                        el = json.loads(txt)
                    except ValueError:
                        continue
                    if isinstance(el, dict) and "type" in el:
                        found = True
                        yield el
        if not found:
            try:
                with open(path, encoding="utf-8") as f:
                    for el in json.load(f).get("elements", []):
                        yield el
            except ValueError:
                return

    @staticmethod
    def _parse(js):
        ways, places, ids = [], [], []
        elements = js.get("elements", []) if isinstance(js, dict) else js
        for el in elements:
            tags = el.get("tags", {}) or {}
            if el.get("type") == "way" and el.get("geometry"):
                rank = ROAD_RANK.get(tags.get("highway"))
                if rank is None:
                    continue
                lats, lons, last = [], [], None
                for p in el["geometry"]:
                    la, lo = round(p["lat"], 5), round(p["lon"], 5)
                    # drop points closer than ~8 m to the last kept one (smaller file, same look)
                    if last and abs(la - last[0]) < 0.00007 and abs(lo - last[1]) < 0.0001:
                        continue
                    lats.append(la)
                    lons.append(lo)
                    last = (la, lo)
                g = el["geometry"][-1]
                if (lats[-1], lons[-1]) != (round(g["lat"], 5), round(g["lon"], 5)):
                    lats.append(round(g["lat"], 5))
                    lons.append(round(g["lon"], 5))
                if len(lats) < 2:
                    continue
                label = (tags.get("ref") or tags.get("name") or "") if rank <= 3 else ""
                ways.append([rank, lats, lons, label[:24]])
                ids.append(el.get("id"))
            elif el.get("type") == "node" and tags.get("name"):
                places.append([tags["name"][:20], round(el["lat"], 5), round(el["lon"], 5), tags.get("place", "")])
        return dict(ways=ways, places=places, ids=ids)

    # ---- drawing
    def draw(self, d, cx, cy, clat, clon, mpp, w, h, colors):
        """Draw roads onto d (an ImageDraw) with (clat, clon) at pixel (cx, cy), mpp meters per pixel."""
        kx = M_PER_DEG_LON * math.cos(math.radians(clat)) / mpp
        ky = M_PER_DEG_LAT / mpp
        hw, hh = w / 2 + 20, h / 2 + 20
        s, n = clat - hh / ky, clat + hh / ky
        west, east = clon - hw / kx, clon + hw / kx
        min_rank = 5 if mpp <= 8 else 4 if mpp <= 32 else 3 if mpp <= 64 else 2 if mpp <= 128 else 1
        widths = {0: 3 if mpp <= 32 else 2, 1: 2, 2: 2 if mpp <= 16 else 1, 3: 1, 4: 1, 5: 1}
        with self.lock:
            ways = self.ways
            places = self.places
        labels = []
        for rank in (5, 4, 3, 2, 1, 0):                   # minor roads first, big roads on top
            if rank > min_rank:
                continue
            col = colors[rank]
            for r, lats, lons, (bs, bw, bn, be), label in ways:
                if r != rank or bn < s or bs > n or be < west or bw > east:
                    continue
                pts = [(cx + (lo - clon) * kx, cy - (la - clat) * ky) for la, lo in zip(lats, lons)]
                d.line(pts, fill=col, width=widths[rank])
                if label and rank <= 2 and len(labels) < 6:
                    mid = pts[len(pts) // 2]
                    if 10 < mid[0] < w - 40 and 10 < mid[1] < h - 10:
                        labels.append((mid, label))
        town = []
        for name, la, lo, kind in places:
            if kind in ("hamlet", "suburb") and mpp > 32:
                continue
            x, y = cx + (lo - clon) * kx, cy - (la - clat) * ky
            if 0 <= x <= w and 0 <= y <= h:
                town.append((x, y, name, kind))
        return labels, town


# ---------------------------------------------------------------- learning: lessons + "explain this"
# Each lesson is a title and a list of short paragraphs. Lines starting with "# " are headings.
LESSONS = [
    ("What a radio signal is", [
        "# Waves you can't see",
        "Every radio, phone, router and key fob talks by making an electric field wiggle back and "
        "forth. That wiggle spreads out as a radio wave at the speed of light.",
        "# Frequency",
        "Frequency is how many wiggles per second, in hertz (Hz). 1 MHz is a million per second; "
        "1 GHz is a billion. WiFi uses 2.4 and 5 GHz, aircraft ADS-B uses 1090 MHz, and "
        "NOAA weather radio sits around 162 MHz.",
        "# Wavelength",
        "Wavelength = speed of light / frequency. 2.4 GHz waves are about 12.5 cm long; 162 MHz "
        "waves are about 1.85 m. Antennas are usually cut to a fraction of the wavelength, which is "
        "why a 1090 MHz ADS-B antenna is short and a weather-radio antenna is long.",
        "# Higher vs lower",
        "Lower frequencies travel farther and bend around things better. Higher frequencies carry "
        "more data but get stopped by walls, trees and bodies more easily.",
    ]),
    ("Reading signal strength (dBm)", [
        "# RSSI",
        "RSSI is how strong a signal is when it reaches you, in dBm (decibels compared to one "
        "milliwatt). The numbers are negative: closer to zero is stronger.",
        "# Rough guide",
        "-30 to -50  right next to you",
        "-50 to -67  strong, same room or building",
        "-67 to -80  usable, getting far",
        "-80 to -95  weak, at the edge of hearing it",
        "# Decibels are a log scale",
        "Every 3 dB is double (or half) the power. Every 10 dB is ten times. So -60 dBm is 10x "
        "stronger than -70, and 100x stronger than -80.",
        "# Distance",
        "In open air, doubling the distance costs about 6 dB. Walls, cars and people cost more, "
        "so RSSI only gives a rough idea of distance. That's why fox hunting works by walking: "
        "if the number climbs, you're getting closer.",
    ]),
    ("WiFi bands and channels", [
        "# 2.4 GHz",
        "Channels 1-14, each 5 MHz apart but about 20 MHz wide, so neighbors overlap. In the US "
        "only 1, 6 and 11 don't overlap, which is why most routers sit on one of those three.",
        "# 5 GHz",
        "Many more channels (36-165) that don't overlap. Faster, but shorter range and weaker "
        "through walls. Some channels (DFS) must move if the router hears weather radar.",
        "# Beacons",
        "Access points shout a beacon about 10 times a second with their name (SSID), address "
        "(BSSID), channel and security. The Biscuit just listens for these, which is passive and "
        "doesn't connect to anything.",
        "# Hidden networks",
        "A hidden network leaves its name blank in the beacon. It still beacons, so it still "
        "shows up; the name just appears when a device connects to it.",
    ]),
    ("WiFi security types", [
        "OPEN: no password, and traffic isn't encrypted over the air. Anyone nearby can read it.",
        "WEP: very old and broken; can be cracked in minutes. Treat it like OPEN.",
        "WPA: old (2003). Better than WEP but outdated.",
        "WPA2-PSK: the common home setup: one shared password. Strong if the password is long.",
        "WPA2/WPA3 Enterprise (-E): each person logs in with their own account. Used by schools "
        "and businesses.",
        "WPA3 (SAE): the newest. Resists password guessing even if someone records the traffic.",
        "OWE: 'Enhanced Open', no password but still encrypted. Common at newer public hotspots.",
    ]),
    ("MAC addresses and randomizing", [
        "# The hardware address",
        "Every WiFi and Bluetooth radio has a 6-byte address like 3C:84:6A:12:34:56. WiFi calls "
        "an access point's address the BSSID.",
        "# Maker prefix (OUI)",
        "The first 3 bytes are normally the maker's ID, bought from the IEEE. That's how Gravy can "
        "spot some devices, like Axon gear (00:25:DF), just from the address.",
        "# Random addresses",
        "Phones and many BLE gadgets make up random addresses so they can't be tracked. You can "
        "tell: if the 2nd character is 2, 6, A or E, the address is 'locally administered', "
        "which almost always means random.",
        "# Why it matters",
        "A random address can change every few minutes, so one phone can look like several "
        "devices. Gravy's 'followed' check looks for the same address showing up at different "
        "places you go.",
    ]),
    ("Bluetooth Classic vs BLE", [
        "# Classic",
        "The older kind, used for audio like headphones and car stereos. It needs a connection "
        "and uses more power.",
        "# BLE (Bluetooth Low Energy)",
        "Built for tiny batteries. Devices send short 'advertising' packets on 3 channels "
        "(37, 38, 39) a few times a second, saying who they are. Watches, tags, sensors, phones "
        "and smart glasses all do this.",
        "# What's in an advertisement",
        "Often a name, a manufacturer ID from the Bluetooth SIG (Apple is 0x004C, Meta is "
        "0x0D53, Axon is 0x034D) and a little data. Gravy matches those IDs to flag devices.",
        "# Range",
        "BLE is low power, so most devices are only heard within about 10-50 m.",
    ]),
    ("Trackers and being followed", [
        "AirTags, Tiles, SmartTags and Chipolos are BLE beacons that phones nearby report to the "
        "owner's account, so they work almost anywhere there are people.",
        "Gravy flags them by name or maker data. A tracker near you in one place is normal; "
        "the same one showing up at several different places you go is the warning sign.",
        "If Gravy marks something 'followed', use Hunt to walk toward it: the clicks speed up "
        "as the signal gets stronger.",
        "Mark your own gear as 'mine' so it never sets off alerts.",
    ]),
    ("GPS: how your position is found", [
        "GPS satellites orbit about 20,000 km up and constantly send the exact time and where "
        "they are, around 1575 MHz.",
        "Your receiver times how long each signal took to arrive. With 4 or more satellites it "
        "can solve for latitude, longitude, height and the exact time.",
        "A 'fix' means it has a position. More satellites spread across the sky gives a better "
        "fix. Indoors or in a car with a metal roof it may take longer or fail.",
        "Gravy stamps every network with the GPS spot where the signal was strongest, which is "
        "what makes the WiGLE map useful.",
    ]),
    ("LoRa and mesh chat", [
        "LoRa uses 'chirps', tones that sweep up in frequency, which can be heard far below the "
        "noise. That's how a tiny radio reaches several miles.",
        "Spreading factor (SF) trades speed for range: SF7 is quick, SF12 is slow but reaches "
        "farthest. Bandwidth and coding rate tune it more.",
        "In the US it uses the 902-928 MHz ISM band, which is license-free at low power.",
        "Meshtastic and MeshCore pass messages from radio to radio, so the mesh grows as more "
        "people join. They're two different languages: both ends must use the same one.",
    ]),
    ("SDR: software-defined radio", [
        "An RTL-SDR dongle is a cheap TV-tuner chip that hands raw radio samples to the computer. "
        "Software then does the job a whole radio used to do.",
        "It tunes about 24-1766 MHz, but only sees about 2-3 MHz of it at once. That's why each "
        "dongle in Gravy gets one job at a time.",
        "The samples are 'IQ' pairs, two numbers that capture both how strong the wave is and "
        "where it is in its wiggle. Decoders turn that into FM audio, aircraft data and more.",
        "Receiving is legal almost everywhere. Some things you hear (like phone calls) you "
        "shouldn't share or use. The dongles can't transmit.",
    ]),
    ("ADS-B and UAT (aircraft)", [
        "Most aircraft broadcast where they are about twice a second on 1090 MHz. That's "
        "ADS-B, and anyone can receive it.",
        "Each plane has a permanent 24-bit ICAO address (6 hex digits) plus a callsign like "
        "UAL123.",
        "UAT on 978 MHz is the US-only version used by many small planes below 18,000 ft.",
        "Squawk is the 4-digit code from air traffic control. 7700 = emergency, 7600 = lost "
        "radio, 7500 = hijack.",
        "Category tells the size: A1 light, A2 small, A3 large, A5 heavy, A7 helicopter.",
    ]),
    ("Weather radio and alerts (SAME)", [
        "NOAA Weather Radio broadcasts on 7 channels from 162.400 to 162.550 MHz, 24/7.",
        "Warnings start with short digital bursts called SAME (the same system as TV and radio "
        "emergency alerts, EAS). They say what the event is, which counties, and how long.",
        "Gravy decodes those bursts, so it can pop up a tornado or blizzard warning even when "
        "you aren't listening.",
    ]),
    ("APRS (ham radio positions)", [
        "APRS is a ham radio system on 144.390 MHz in North America. Stations send their "
        "position, weather or short messages as 1200-baud audio tones.",
        "Every packet has a callsign, often with a number after it (like N0CALL-9; -9 usually "
        "means a car).",
        "Digipeaters and internet gateways relay packets, so one beacon can spread across a "
        "whole region.",
    ]),
    ("Sensors: 315 / 433 / 915 MHz", [
        "Tire pressure sensors, weather stations, doorbells and key fobs use simple, "
        "unlicensed bursts on 315, 433.92 or 915 MHz.",
        "Each sensor usually sends an ID, so you can tell your own car's tires from a passing truck.",
        "These signals are usually not encrypted, which is a privacy issue: they can show when "
        "a certain car drives by.",
    ]),
    ("Weather balloons (radiosondes)", [
        "The National Weather Service launches balloons twice a day (around 00Z and 12Z) from "
        "about 90 US sites.",
        "Each carries a radiosonde that sends temperature, humidity, pressure and GPS "
        "position around 400-406 MHz as it climbs to about 100,000 ft, then pops and falls.",
        "People chase and recover them. Gravy shows where they are and where they're heading.",
    ]),
    ("Airband (aircraft voice)", [
        "Pilots and controllers talk on 118-137 MHz using AM, not FM. AM keeps working when two "
        "people talk at once, which matters for safety.",
        "121.5 MHz is the emergency frequency every aircraft can use.",
        "Squelch hides the hiss between transmissions; turn it up if you hear static, down if "
        "you miss quiet calls.",
        "It's legal to listen in the US. Never transmit on airband.",
    ]),
    ("Reading a spectrum / waterfall", [
        "A spectrum shows frequency left to right and strength up and down. Peaks are signals.",
        "A waterfall stacks the spectrum over time, so short bursts show up as dots and steady "
        "carriers as lines.",
        "The flat floor is the noise floor. A signal needs to stand well above it to be decoded.",
        "Signal hunt clicks faster the higher the strongest peak stands above the noise, so you "
        "can walk toward a transmitter.",
    ]),
    ("Wardriving rules of the road", [
        "Gravy only listens. Logging broadcast beacons is legal in the US, but connecting to "
        "networks you don't own, or breaking into them, is not.",
        "Don't publish people's private info. WiGLE shows networks, not who owns them.",
        "Use privacy zones (GPS screen) so your home and work don't get uploaded.",
        "Never look at the screen while driving. Let the sounds tell you what's happening.",
    ]),
]

SCREEN_LESSON = {0: "Reading signal strength (dBm)", 1: "WiFi bands and channels", 2: "Bluetooth Classic vs BLE",
                 3: "Bluetooth Classic vs BLE", 4: "GPS: how your position is found", 5: "LoRa and mesh chat",
                 6: "Wardriving rules of the road", 7: "Reading signal strength (dBm)",
                 8: "Trackers and being followed", 9: "Reading signal strength (dBm)",
                 10: "ADS-B and UAT (aircraft)", 11: "SDR: software-defined radio",
                 12: "Reading signal strength (dBm)", 13: "GPS: how your position is found"}
RADIO_LESSON = {0: "SDR: software-defined radio", 1: "Weather radio and alerts (SAME)",
                2: "Sensors: 315 / 433 / 915 MHz", 3: "APRS (ham radio positions)",
                4: "Weather balloons (radiosondes)", 5: "Airband (aircraft voice)",
                6: "Reading a spectrum / waterfall"}

SEC_EXPLAIN = {
    "OPEN": "No password and no encryption: anyone nearby can read the traffic.",
    "WEP": "Very old and easily cracked. About as safe as open.",
    "WPA": "Old (2003) WPA. Outdated but better than WEP.",
    "WPA/2": "Allows old WPA and WPA2, kept for old devices.",
    "WPA2": "WPA2 with one shared password: the usual home setup.",
    "WPA2-E": "WPA2 Enterprise: everyone logs in with their own account.",
    "WPA3": "WPA3, the newest. Resists password guessing.",
    "WPA3-E": "WPA3 Enterprise: the strongest business setup.",
    "WPA2/3": "Accepts WPA2 or WPA3 so old and new devices can join.",
    "W2/3-E": "Enterprise, WPA2 or WPA3.",
    "OWE": "Enhanced Open: no password, but still encrypted.",
    "WAPI": "A Chinese standard you rarely see in the US.",
}
CAT_EXPLAIN = {
    "police": "Police equipment. Axon makes body cameras and Tasers that use Bluetooth to sync and "
              "to start recording automatically.",
    "tracker": "A Bluetooth tracker. Normal near its owner; worth checking if it keeps showing up "
               "wherever you go.",
    "glasses": "Smart glasses with a camera. The wearer may be recording photos or video.",
    "skimmer": "Cheap Bluetooth serial modules like these are often hidden in gas pump card "
               "skimmers. It's only a hint: hobby gadgets use them too.",
    "drone": "A drone or its controller, found by its WiFi name or maker.",
    "camera": "A camera device in setup mode.",
    "tool": "A hacker or security-testing gadget nearby.",
    "flock": "Flock Safety license plate reader camera. It reads and logs passing plates.",
}


def rssi_words(rssi):
    if rssi is None:
        return "unknown"
    if rssi >= -50:
        return "very strong, very close"
    if rssi >= -67:
        return "strong, fairly close"
    if rssi >= -80:
        return "medium, some distance away"
    return "weak, far away or behind walls"


def rough_distance(rssi, ref=-40, n=2.7):
    """Very rough distance guess from RSSI (log-distance path loss, 1 m reference)."""
    try:
        m = 10 ** ((ref - rssi) / (10 * n))
    except (TypeError, OverflowError):
        return ""
    if m < 1:
        return "under 1 m"
    if m < 100:
        return "about %d m (%d ft)" % (round(m), round(m * 3.28))
    return "over 100 m"


def mac_facts(mac):
    out = []
    try:
        first = int(mac[:2], 16)
    except (ValueError, TypeError):
        return out
    if first & 0x02:
        out.append("Address: %s. The 2nd character (%s) means it's locally made up, so this is "
                   "almost certainly a RANDOM address that may change." % (mac, mac[1]))
    else:
        out.append("Address: %s. It's a real maker address: the first half (%s) is the maker's "
                   "ID (OUI)." % (mac, mac[:8]))
    if first & 0x01:
        out.append("The lowest bit of the first byte is set, which marks a group (multicast) address.")
    return out


# ---------------------------------------------------------------- list menus, arrow keys, explain views
# The CardputerZero's arrow keys are printed on F (up), Z (left), X (down) and C (right).
ARROW_LETTERS = {"f": "up", "z": "left", "x": "down", "c": "right"}
LESSON_BY_TITLE = {t: p for t, p in LESSONS}


def _ago(t):
    s = max(0, int(time.time() - t))
    if s < 60:
        return "%ds" % s
    if s < 3600:
        return "%dm" % (s // 60)
    return "%dh%02dm" % (s // 3600, s % 3600 // 60)


class NavMixin:
    """Home list, Settings list, Learn list and the 'explain this' detail view."""

    def _nav_init(self):
        self.dm_peer = None         # dict(key, name) while in a direct-message conversation
        self.contacts_sel = 0
        self.nodes_sel = 0
        self.view = "home"          # "home" | "settings" | "learn" | "detail" | None (on a screen)
        self.home_sel = 0
        self.set_sel = 0
        self.learn_sel = 0
        self.detail = None
        self.menu_from_home = False
        self._drops = None
        self._rain_t = 0.0
        self._glyphs = None

    # ---- what counts as typing (letters must type, not move)
    def _typing(self):
        return (self.keyedit is not None or self.ota_form is not None or self.fix_serials
                or (self.view is None and self.screen == 5 and not self.menu))

    # ---- lists
    def home_items(self):
        b, s = self.b, self.s
        with s.lock:
            nw, nb, nn = len(s.wifi), len(s.bt), len(s.notable) + len(s.flock)
        fx = self.g.snapshot()
        items = []
        if b.running_cmd:
            items.append(("Stop scanning", MODES[self.mode][0], BAD, lambda: self._screen_key("space")))
        else:
            items.append(("Start scanning", MODES[self.mode][0] + (" (Cardputer)" if self.use_local() else "")
                          if b.state == "connected" or self.use_local() else
                          "Biscuit off" if b.state == "off" else
                          "Biscuit not found" if b.state == "stopped" else "no Biscuit",
                          GOOD if b.state == "connected" or self.use_local() else DIM,
                          lambda: self._screen_key("space")))
        items.append(("Scan mode", MODES[self.mode][0], DIM, self._open_mode_menu))
        items.append(("Dashboard", "", DIM, lambda: self._open_screen(0)))
        items.append(("WiFi networks", str(nw), BLUE, lambda: self._open_screen(1)))
        items.append(("Bluetooth devices", str(nb), GOOD, lambda: self._open_screen(2)))
        items.append(("Alerts", str(nn), BAD if nn else DIM, lambda: self._open_screen(8)))
        items.append(("Radar", "", DIM, lambda: self._open_screen(7)))
        if self.hunt:
            items.append(("Fox hunt", self.hunt.get("name") or self.hunt["mac"][-8:], WARN,
                          lambda: self._open_screen(9)))
        bat = b.status_json.get("battery")
        pro = {"connected": "connected", "scanning": "searching", "connecting": "connecting",
               "idle": "offline", "off": "search off", "stopped": "not found"}.get(b.state, b.state)
        if b.state == "connected" and isinstance(bat, int) and bat >= 0:
            pro += " %d%%" % bat
        if self.use_local():
            pro = "not in use"
        items.append(("Biscuit Pro", pro, GOOD if b.state == "connected" else WARN, lambda: self._open_screen(3)))
        items.append(("GPS", ("%d sats" % fx.sats) if fx.valid else "no fix", GOOD if fx.valid else WARN,
                      lambda: self._open_screen(4)))
        lora = ("MeshCore" if self.m.net == "meshcore" else "Meshtastic") if self.m.state != "off" else "off"
        if self.m.unread:
            lora += " · %d new" % self.m.unread
        items.append(("LoRa chat", lora, ACC if self.m.unread else DIM, self._open_public_chat))
        dmn = self.m.dm_unread() if hasattr(self.m, "dm_unread") else 0
        items.append(("Direct messages", ("%d new" % dmn) if dmn else "", NODEC if dmn else DIM,
                      self._open_contacts))
        t = getattr(self.m, "terminus", None)
        if t is not None and self.cfg.get("lora_terminus", True):
            tc = self.terminus_contact() or self._terminus_self_contact()
            if self.cfg.get("lora_route") == "terminus":
                tr = "via Tailscale" if t.state == "connected" else "can't reach"
            else:
                tr = "LoRa" if self.terminus_contact() else ("via Tailscale" if t.state == "connected" else "can't reach")
            items.append(("Terminus", tr + " · P S L H", GOOD if tc else DIM, self.open_terminus_chat))
        npos = sum(1 for c in (self.m.contacts() if hasattr(self.m, "contacts") else []) if c.get("lat"))
        items.append(("Mesh nodes", ("%d with location" % npos) if npos else "", BLUE if npos else DIM,
                      lambda: setattr(self, "view", "nodes")))
        items.append(("Map", "roads ready" if self.roads.has_data() else "", BLUE if self.roads.has_data() else DIM,
                      lambda: (setattr(self, "map_focus", None), self._open_screen(self.MAP_SCREEN))))
        planes = 0
        if self.adsb is not None and self.adsb.state not in ("off", "no receiver"):
            with self.adsb.lock:
                planes = sum(1 for p in self.adsb.planes.values() if time.time() - p["last"] < 60)
        items.append(("Aircraft", str(planes) if planes else "", DIM, lambda: self._open_screen(10)))
        items.append(("Radio / SDR", "%d dongle%s" % (len(self.sdr.dongles), "" if len(self.sdr.dongles) == 1 else "s")
                      if self.sdr else "", DIM, lambda: self._open_screen(11)))
        items.append(("Uploads", "", DIM, lambda: self._open_screen(6)))
        items.append(("Learn about signals", "%d lessons" % len(LESSONS), ACC, self._open_learn))
        items.append(("Settings", THEME["LABEL"], DIM, self._open_settings))
        return items

    SETTINGS_ORDER = ["Text size", "Battery saver", "Brightness", "Screen off after", "Power use",
                      "Scan with", "Look for Biscuit", "Cardputer Wi-Fi", "Theme", "Code rain", "Sounds", "Sound settings",
                      "Auto-cycle screens", "LoRa network", "LoRa radios", "GPS from LoRa board", "Map roads"]

    def settings_items(self):
        items = self._settings_items()
        order = {n: i for i, n in enumerate(self.SETTINGS_ORDER)}
        return sorted(items, key=lambda it: order.get(it[0], 100 + items.index(it)))

    def _settings_items(self):
        on = lambda k, d=True: "on" if self.cfg.get(k, d) else "off"
        return [
            ("Text size", TEXT_SIZES.get(self.cfg.get("text_size", "normal"), TEXT_SIZES["normal"])[2],
             self._next_text_size),
            ("Theme", THEME["LABEL"], self._next_theme),
            ("Code rain", on("rain"), lambda: self._toggle("rain", True, "Code rain")),
            ("Sounds", on("sound"), lambda: self._screen_key("s")),
            ("Sound settings", "", lambda: self._open_screen(12)),
            ("Auto-cycle screens", on("cycle_on", False), self._toggle_cycle),
            ("LoRa network", "MeshCore" if self.m.net == "meshcore" else "Meshtastic",
             lambda: self._screen_key("n")),
            ("Battery saver", "on" if self.cfg.get("saver") else "off", self._toggle_saver),
            ("Brightness", "%d%%" % int(self.cfg.get("brightness", 100)) if backlight_max() != 1 else
             "on/off only", self._next_brightness),
            ("Screen off after", self._off_label(self.screen_off_after()), self._next_screen_off),
            ("Power use", "battery %d%%" % battery_percent() if battery_percent() is not None else "",
             self.explain_power),
            ("Scan with", "Cardputer radios" if self.cfg.get("scanner") == "cardputer" else "Biscuit",
             self._toggle_scanner),
            ("Look for Biscuit", ("stopped, select to look again" if self.b.gave_up else "on")
             if self.cfg.get("biscuit_on", True) else "off (LoRa only)",
             self._toggle_biscuit),
            ("Cardputer Wi-Fi", "%s · %s" % (WIFI_LABEL[self.wifictl.mode], "on" if self.wifictl.is_on() else "off")
             if getattr(self, "wifictl", None) else "", self._next_wifi_mode),
            ("Map roads", "ready" if self.roads.has_data() else ("downloading" if self.roads.busy else "none"),
             self.explain_maps),
            ("GPS from LoRa board", "on" if self.cfg.get("board_gps", True) else "off",
             lambda: self._toggle("board_gps", True, "GPS from LoRa board")),
            ("LoRa radios", "%d" % len(self.m.links()) if hasattr(self.m, "links") else "",
             self.explain_radios),
            ("Upload keys (WiGLE, WDGWars)", "", self._open_keys),
            ("Biscuit firmware update", "", self._open_ota),
            ("Quit Gravy", "", lambda: "quit"),
        ]

    # ---- actions used by the lists
    def _screen_key(self, name, ch=None):
        return self._key_screen(name, ch if ch is not None else name, self._loop, self._bis)

    def _open_screen(self, i):
        self.view = None
        self.menu = False
        self.goto(i)
        if i == 3 and self.b.client:
            asyncio.run_coroutine_threadsafe(self.b.read_settings(), self._loop)
            asyncio.run_coroutine_threadsafe(self.b.poll_status(), self._loop)

    def _open_public_chat(self):
        self.dm_peer = None
        self._open_screen(5)

    def _open_contacts(self):
        self.view = "contacts"
        self.dm_peer = None

    def open_dm(self, c):
        self.dm_peer = dict(key=c["key"], name=c["name"])
        if hasattr(self.m, "mark_read"):
            self.m.mark_read(c["key"])
        self.compose = ""
        self.emoji_sel = None          # a new chat starts with the picker closed
        self.chat_scroll = 0
        self._open_screen(5)

    def contact_items(self):
        cs = self.m.contacts() if hasattr(self.m, "contacts") else []
        cs = sorted(cs, key=lambda c: not self.is_terminus_peer(c))      # Terminus pinned on top
        now = time.time()
        items = []
        for c in cs:
            when = max(c.get("last_msg", 0), c.get("last") or 0)
            right = ("%d new" % c["unread"]) if c.get("unread") else (_ago(when) + " ago" if when else "")
            items.append((c["name"], right, NODEC if c.get("unread") else DIM, lambda c=c: self.open_dm(c)))
        return items

    def node_where(self, c):
        """(distance text, arrow, compass word) from our GPS to contact c, or None."""
        fx = self.g.snapshot()
        if not (c.get("lat") and fx.valid):
            return None
        m = meters(fx.lat, fx.lon, c["lat"], c["lon"])
        b = bearing_deg(fx.lat, fx.lon, c["lat"], c["lon"])
        mi = m / 1609.34
        dist = "%d ft" % (m * 3.28084) if mi < 0.1 else "%.1f mi" % mi if mi < 100 else "%d mi" % mi
        return dist, ARROWS[int(((b + 22.5) % 360) // 45)], compass(b), b

    def node_items(self):
        cs = self.m.contacts() if hasattr(self.m, "contacts") else []
        cs = sorted(cs, key=lambda c: (not c.get("lat"), -(c.get("pos_t") or c.get("last") or 0)))
        items = []
        for c in cs:
            w = self.node_where(c)
            when = c.get("pos_t") or c.get("last") or 0
            age = (_ago(when) + " ago") if when else ""
            if w:
                right, col = "%s %s %s · %s" % (w[1], w[0], w[2], age), BLUE
            elif c.get("lat"):
                right, col = "location · %s" % age, BLUE
            else:
                right, col = "no location", DIM
            items.append((c["name"], right, col, lambda c=c: self.explain_node(c)))
        return items

    def explain_node(self, c):
        net = NETS.get(self.m.net, "LoRa")
        rows = [("a", "Send %s a direct message" % c["name"], lambda: self.open_dm(c))]
        if c.get("lat"):
            rows.append(("a", "Show %s on the map" % c["name"],
                         lambda: (setattr(self, "map_focus", c["key"]), self._open_screen(self.MAP_SCREEN))))
        w = self.node_where(c)
        if c.get("lat"):
            rows.append(("h", "Where it is", None))
            if w:
                rows.append(("k", "%s away, to the %s (%d°)  %s" % (w[0], {"N": "north", "NE": "northeast",
                             "E": "east", "SE": "southeast", "S": "south", "SW": "southwest", "W": "west",
                             "NW": "northwest"}[w[2]], w[3], w[1]), None))
            else:
                rows.append(("t", "Your own GPS has no fix, so Gravy can't work out distance or direction yet.",
                             None))
            rows.append(("k", "Location %.5f, %.5f" % (c["lat"], c["lon"]), None))
            if c.get("alt") is not None:
                rows.append(("k", "Altitude %d m (%d ft)" % (c["alt"], c["alt"] * 3.28084), None))
            if c.get("pos_t"):
                rows.append(("k", "Location shared %s ago." % _ago(c["pos_t"]), None))
        else:
            rows.append(("h", "No location", None))
            rows.append(("t", "This node hasn't shared where it is. Its owner has to turn on location "
                         "sharing (and have a GPS fix).", None))
        rows.append(("h", "Radio", None))
        if c.get("last"):
            rows.append(("k", "Last heard %s ago on %s." % (_ago(c["last"]), net), None))
        if c.get("hops") not in (None, -1, 255):
            rows.append(("k", "%s." % ("Heard directly" if c["hops"] == 0 else
                                       "%d hop%s away (relayed)" % (c["hops"], "" if c["hops"] == 1 else "s")),
                         None))
        if c.get("snr") is not None:
            rows.append(("k", "Signal-to-noise %.1f dB." % c["snr"], None))
        rows.append(("h", "How this works", None))
        if self.m.net == "meshcore":
            rows.append(("t", "MeshCore radios can put their location in their adverts. Gravy shows the "
                         "location from the latest advert, so it only moves when they send a new one. "
                         "On Squatch Mesh, turn on location sharing and send an advert after moving.", None))
        else:
            rows.append(("t", "Meshtastic radios broadcast their position on a timer (often every 15 "
                         "minutes, sooner when moving with smart position on).", None))
        rows.append(("t", "Sharing your location on a public mesh lets anyone in range see it. "
                     "Only share it where you're comfortable.", None))
        rows.append(self._lesson_action("LoRa and mesh chat"))
        self.open_detail(c["name"], rows, back="nodes")

    def _open_mode_menu(self):
        self.view = None
        self.menu = True
        self.menu_sel = self.mode
        self.menu_from_home = True

    def _open_settings(self):
        self.view = "settings"

    def _open_learn(self):
        self.view = "learn"

    def _open_keys(self):
        self._open_screen(6)
        self._screen_key("k")

    def _open_ota(self):
        self._open_screen(3)
        self._screen_key("u")

    def _next_theme(self):
        self._screen_key("t")

    def _toggle(self, key, default, label):
        self.cfg[key] = not self.cfg.get(key, default)
        save_config(self.cfg)
        self.toast = ("%s %s" % (label, "on" if self.cfg[key] else "off"), time.time())

    def _next_text_size(self):
        order = list(TEXT_SIZES)
        cur = self.cfg.get("text_size", "normal")
        nxt = order[(order.index(cur) + 1) % len(order)] if cur in order else "normal"
        self.cfg["text_size"] = nxt
        save_config(self.cfg)
        self.set_theme(self.theme)          # rebuild the fonts
        if self.detail:
            self.detail["lines"] = None      # re-wrap at the new size
        self.toast = ("Text: %s" % TEXT_SIZES[nxt][2], time.time())

    @staticmethod
    def _off_label(sec):
        if not sec:
            return "never"
        return "%d s" % sec if sec < 60 else "%d min" % (sec // 60)

    def _next_brightness(self):
        steps = [100, 70, 40, 20]
        cur = int(self.cfg.get("brightness", 100))
        nxt = steps[(steps.index(cur) + 1) % len(steps)] if cur in steps else 100
        self.cfg["brightness"] = nxt
        save_config(self.cfg)
        set_backlight(nxt)
        self.toast = ("Brightness %d%%" % nxt if backlight_max() != 1 else
                      "This screen can only be on or off", time.time())

    def _next_screen_off(self):
        steps = [0, 30, 60, 120, 300]
        cur = self.screen_off_after()
        nxt = steps[(steps.index(cur) + 1) % len(steps)] if cur in steps else 0
        self.cfg["screen_off"] = nxt
        save_config(self.cfg)
        self.toast = ("Screen stays on" if not nxt else
                      "Screen off after %s idle (any key wakes it)" % self._off_label(nxt), time.time())

    SAVER_KEYS = ("brightness", "screen_off", "rain", "wifi_mode")

    def _toggle_saver(self):
        """One switch: dimmer screen, screen off after 1 min, no code rain, Wi-Fi off, slower redraws
        and slower Biscuit searching. Turning it off puts your own settings back."""
        if not self.cfg.get("saver"):
            self.cfg["saver_prev"] = {k: self.cfg.get(k) for k in self.SAVER_KEYS}
            self.cfg.update(saver=True, brightness=40, screen_off=60, rain=False, wifi_mode="off")
            self.toast = ("Battery saver on", time.time())
        else:
            prev = self.cfg.pop("saver_prev", {}) or {}
            for k in self.SAVER_KEYS:
                if prev.get(k) is None:
                    self.cfg.pop(k, None)
                else:
                    self.cfg[k] = prev[k]
            self.cfg["saver"] = False
            self.toast = ("Battery saver off", time.time())
        save_config(self.cfg)
        set_backlight(int(self.cfg.get("brightness", 100)))
        w = getattr(self, "wifictl", None)
        if w is not None:
            threading.Thread(target=w.apply_mode, daemon=True).start()

    def explain_power(self):
        rows = []
        bp = battery_percent()
        bd = battery_details()
        if bp is not None:
            line = "Battery: %d%%" % bp
            if bd and bd["status"]:
                line += ", %s" % bd["status"].lower()
            rows.append(("k", line + ".", None))
        if bd and bd["ma"] is not None:
            charging = bd["status"].lower() in ("charging", "full")
            draw = "Drawing %d mA" % bd["ma"] if not charging else "Charging at %d mA" % bd["ma"]
            if bd["volts"]:
                draw += " at %.2f V (%.1f W)" % (bd["volts"], bd["ma"] * bd["volts"] / 1000.0)
            rows.append(("k", draw + ".", None))
            left = bd["to_full"] if charging else bd["to_empty"]
            if left:
                rows.append(("k", "%s: about %dh %02dm." % ("Full in" if charging else "Empty in",
                                                           left // 60, left % 60), None))
            rows.append(("t", "Tip: open this page again after changing a setting to see the "
                         "draw go up or down. Unplug the charger for a true reading.", None))
        rows.append(("a", "Battery saver: turn %s" % ("off" if self.cfg.get("saver") else "on"),
                     lambda: (self._toggle_saver(), setattr(self, "view", "settings"))))
        running = [s for s, info in (self.sdr.procs.items() if self.sdr else []) if info.get("procs")]
        svc = [s for s, r in self.cfg.get("sdr_roles", {}).items() if r in SERVICE_ROLES]
        if running or svc:
            rows.append(("a", "Turn off all SDR dongle jobs", lambda: (self._sdr_all_off(),
                                                                       setattr(self, "view", "settings"))))
        rows.append(("h", "What's using power right now", None))
        rows.append(("k", "Screen: %s, brightness %d%%, off after %s." % (
            "on", int(self.cfg.get("brightness", 100)), self._off_label(self.screen_off_after())), None))
        rows.append(("k", "Code rain: %s (it redraws the screen 5 times a second)." %
                     ("on" if self.rain_on() else "off"), None))
        w = getattr(self, "wifictl", None)
        if w is not None:
            rows.append(("k", "Cardputer Wi-Fi: %s." % ("on" if w.is_on() else "off"), None))
        rows.append(("k", "Biscuit search: %s, link %s." % ("on" if self.cfg.get("biscuit_on", True) else "off",
                                                          self.b.state), None))
        if self.use_local():
            rows.append(("k", "Scanning with the Cardputer's radios: %s." % (
                "on (Wi-Fi stays on while scanning)" if self.local.running else "off"), None))
        n_sdr = len(self.sdr.dongles) if self.sdr else 0
        rows.append(("k", "SDR dongles plugged in: %d, jobs running: %d." % (n_sdr, len(set(running) | set(svc))),
                     None))
        usb = len(getattr(self.m, "usb", {}) or {})
        rows.append(("k", "USB LoRa boards: %d.  LoRa cap: %s." % (usb, self.m.cap.state if hasattr(self.m, "cap")
                                                                   else self.m.state), None))
        rows.append(("h", "Biggest battery users", None))
        rows.append(("t", "1. SDR dongles. Each one can pull a third of an amp while it runs, more than the "
                     "whole Cardputer. Turn off jobs you aren't using, or unplug the dongle.", None))
        rows.append(("t", "2. The screen backlight. Lower brightness and a short screen-off time help a lot.", None))
        rows.append(("t", "3. Radios searching. Bluetooth hunting for a Biscuit that isn't there, Wi-Fi "
                     "looking for networks, and LoRa transmitting all cost power. Receiving costs less "
                     "than sending.", None))
        rows.append(("t", "4. The processor. Animations like code rain and the radar keep it busy; still "
                     "screens let it rest.", None))
        rows.append(("t", "Battery saver does 2, 3 and 4 in one switch: 40% brightness, screen off after "
                     "1 minute, no code rain, Wi-Fi off, slower redraws, and a slower Biscuit search.", None))
        self.open_detail("Power use", rows, back="settings")

    def _sdr_all_off(self):
        for dg in list(self.sdr.dongles):
            try:
                self.sdr.set_role(dg["serial"], "off")
            except Exception:  # noqa: BLE001
                log_err("sdr off")
        self.toast = ("All SDR jobs off", time.time())

    def use_local(self):
        return self.cfg.get("scanner") == "cardputer" and getattr(self, "local", None) is not None

    def _toggle_scanner(self):
        """Scan with the Biscuit, or with the Cardputer's own radios."""
        b = self.b
        if self.cfg.get("scanner") == "cardputer":
            if getattr(self, "local", None) is not None and self.local.running:
                self.local.stop()
                b.running_cmd = ""
            self.cfg["scanner"] = "biscuit"
            self.cfg["biscuit_on"] = True
            self.toast = ("Scanning with the Biscuit", time.time())
        else:
            if b.running_cmd and b.client:
                asyncio.run_coroutine_threadsafe(b.stop(), self._loop)
            self.cfg["scanner"] = "cardputer"
            self.cfg["biscuit_on"] = False               # the Bluetooth radio is ours now
            self.toast = ("Scanning with the Cardputer's radios - SPACE to start", time.time())
        save_config(self.cfg)

    def _toggle_biscuit(self):
        if self.use_local():
            self.toast = ("Using the Cardputer's radios - change 'Scan with' first", time.time())
            return
        if self.b.gave_up and self.cfg.get("biscuit_on", True):     # stopped looking: look again
            self.b.retry = True
            self.toast = ("Looking for the Biscuit again", time.time())
            return
        on = not self.cfg.get("biscuit_on", True)
        self.cfg["biscuit_on"] = on
        save_config(self.cfg)
        self.b.fails_in_row = 0
        self.toast = ("Looking for the Biscuit" if on else "Biscuit search off - LoRa only", time.time())

    def _next_wifi_mode(self):
        w = self.wifictl
        nxt = WIFI_MODES[(WIFI_MODES.index(w.mode) + 1) % len(WIFI_MODES)]
        self.cfg["wifi_mode"] = nxt
        save_config(self.cfg)
        threading.Thread(target=w.apply_mode, daemon=True).start()
        self.toast = ({"auto": "Wi-Fi: off only if the Biscuit can't connect",
                       "off": "Wi-Fi: off while Gravy runs",
                       "on": "Wi-Fi: always on"}[nxt], time.time())

    def _toggle_cycle(self):
        on = not self.cfg.get("cycle_on")
        self.cfg["cycle_on"] = on
        save_config(self.cfg)
        self.cycle_t = time.time()
        self.toast = ("Auto-cycle %s" % ("on" if on else "off"), time.time())

    def go_home(self):
        self.view = "home"
        self.menu = False
        self.detail = None

    # ---- the detail ("explain") view
    def open_detail(self, title, rows, back=None):
        """rows: list of (kind, text, action). kind: h heading, t text, k fact, a action."""
        self.detail = dict(title=title, rows=rows, lines=None, sel=0, top=0, back=back)
        self.view = "detail"

    def lesson_rows(self, title):
        rows = []
        for p in LESSON_BY_TITLE.get(title, []):
            rows.append(("h", p[2:], None) if p.startswith("# ") else ("t", p, None))
        return rows

    def open_lesson(self, title, back):
        self.open_detail(title, self.lesson_rows(title), back)

    def _lesson_action(self, title):
        return ("a", "Lesson: " + title, lambda: self.open_lesson(title, self._detail_back_here()))

    def _detail_back_here(self):
        """Going back from a lesson opened inside a detail returns to that detail."""
        cur = self.detail
        return ("detail", cur) if cur else None

    def _hunt_action(self, item_sel):
        def go():
            self.sel = item_sel
            self.start_hunt()
            if self.hunt:
                self._open_screen(9)
        return ("a", "Fox-hunt it (walk toward the clicks)", go)

    def _mine_action(self, mac, item_sel):
        mine = mac in self.cfg.get("ignore", [])

        def go():
            self.sel = item_sel
            self.toggle_ignore()
            self.view = None
        return ("a", "Not mine after all" if mine else "Mark as mine (no alerts)", go)

    def explain_selected(self):
        """Right arrow on a screen: explain the picked thing, or the screen itself."""
        sc = self.screen
        if sc in (1, 2, 8) and self.list_items:
            idx = min(self.sel, len(self.list_items) - 1)
            it = self.list_items[idx]
            if sc == 8:
                return self.explain_alert(it, idx)
            return self.explain_device(it, "wifi" if sc == 1 else "bt", idx)
        if sc == 10 and self.adsb is not None:
            p = self._sky_pick()
            if p:
                return self.explain_plane(p)
        return self.explain_screen(sc)

    def _sky_pick(self):
        now = time.time()
        with self.adsb.lock:
            planes = [dict(p) for p in self.adsb.planes.values() if now - p["last"] < 60]
        planes.sort(key=lambda p: (p["dist_km"] is None, p["dist_km"] or 0, -(p["alt_ft"] or 0)))
        if not planes:
            return None
        return planes[min(self.sel, len(planes) - 1)]

    def explain_device(self, s, kind, idx):
        rows = []
        if kind == "wifi":
            rows.append(("h", "What it is", None))
            if s.name:
                rows.append(("t", 'A WiFi access point (a router or hotspot) calling itself "%s".' % s.name, None))
            else:
                rows.append(("t", "A HIDDEN WiFi network: it beacons but leaves its name blank.", None))
            if s.ch:
                f = wifi_freq(s.ch)
                band = "2.4 GHz" if s.ch <= 14 else "5 GHz"
                extra = " Channels 1, 6 and 11 are the ones that don't overlap." if s.ch <= 14 else ""
                rows.append(("k", "Channel %d = %d MHz, in the %s band.%s" % (s.ch, f, band, extra), None))
            short = SEC_SHORT.get(s.sec, s.sec.strip("[]"))
            rows.append(("k", "Security %s: %s" % (short, SEC_EXPLAIN.get(short, "an uncommon type.")), None))
        else:
            rows.append(("h", "What it is", None))
            t = (s.type or "BLE").upper()
            if "BLE" in t or "LE" == t:
                what = "a Bluetooth Low Energy device sending short advertisements"
            else:
                what = "a Bluetooth Classic device (audio gear, car stereos, older gadgets)"
            rows.append(("t", "%s is %s." % (('"%s"' % s.name) if s.name else "This unnamed device", what), None))
        rows.append(("h", "Signal", None))
        rows.append(("k", "%d dBm now: %s. Strongest heard: %d dBm." % (s.rssi, rssi_words(s.rssi), s.best), None))
        dist = rough_distance(s.best)
        if dist:
            rows.append(("t", "Rough distance at its strongest: %s. Walls and bodies make this very rough." % dist,
                         None))
        rows.append(("h", "Address", None))
        for line in mac_facts(s.mac):
            rows.append(("t", line, None))
        rows.append(("h", "History", None))
        rows.append(("k", "Heard %d times. First %s ago, last %s ago." % (s.hits, _ago(s.first), _ago(s.last)), None))
        if s.spots:
            rows.append(("k", "Logged at %d spot%s with GPS." % (len(s.spots), "" if len(s.spots) == 1 else "s"), None))
        if s.node:
            rows.append(("k", "Found by Biscuit Node %s, not the Pro itself." % s.node, None))
        if s.following:
            rows.append(("h", "Warning", None))
            rows.append(("t", "This one has shown up at several different places you've been.", None))
        if s.tag:
            nb = self.s.notable.get(s.mac)
            cat = nb["sig"]["cat"] if nb else ""
            rows.append(("h", "Flagged: " + s.tag, None))
            if cat in CAT_EXPLAIN:
                rows.append(("t", CAT_EXPLAIN[cat], None))
        rows.insert(0, self._mine_action(s.mac, idx))
        rows.insert(0, self._hunt_action(idx))
        rows.append(self._lesson_action("WiFi bands and channels" if kind == "wifi" else "Bluetooth Classic vs BLE"))
        if kind == "wifi":
            rows.append(self._lesson_action("WiFi security types"))
        rows.append(self._lesson_action("MAC addresses and randomizing"))
        rows.append(self._lesson_action("Reading signal strength (dBm)"))
        name = s.name or ("hidden network" if kind == "wifi" else s.mac)
        self.open_detail(name, rows)

    def explain_alert(self, r, idx):
        rows = [self._hunt_action(idx)]
        if r.get("mac"):
            rows.append(self._mine_action(r["mac"], idx))
        rows.append(("h", "What it is", None))
        rows.append(("t", CAT_EXPLAIN.get(r["cat"], "A device Gravy knows how to recognize."), None))
        rows.append(("k", "Match: %s" % ("strong, this is very likely what it says" if r["conf"] == "high"
                                         else "weak, only a hint; other things can look like this"), None))
        nb = self.s.notable.get(r.get("mac", ""))
        sig = nb["sig"] if nb else None
        if sig:
            rows.append(("h", "How Gravy spotted it", None))
            if sig.get("oui"):
                rows.append(("t", "Its address starts with a maker prefix registered to this company (%s)."
                             % ", ".join(sig["oui"]), None))
            if sig.get("company"):
                rows.append(("t", "Its Bluetooth ads carry the maker ID %s from the Bluetooth SIG list."
                             % ", ".join("0x%04X" % c for c in sig["company"]), None))
            for k, how in (("name_prefix", "Its name starts with"), ("name_contains", "Its name contains"),
                           ("ssid_prefix", "Its WiFi name starts with"), ("ssid_contains", "Its WiFi name contains"),
                           ("mac", "Its address is exactly")):
                if sig.get(k):
                    rows.append(("t", "%s %s." % (how, " / ".join('"%s"' % x for x in sig[k])), None))
        elif r["cat"] == "flock":
            rows.append(("h", "How Gravy spotted it", None))
            rows.append(("t", "The Biscuit's Flock detector matched it (method: %s). Strong methods are "
                         "maker data, name and WiFi probe patterns." % r["label"].split("(")[-1].rstrip(")"), None))
        rows.append(("h", "Signal", None))
        if r.get("kind") != "adsb":
            rows.append(("k", "%d dBm: %s." % (r["rssi"], rssi_words(r["rssi"])), None))
        rows.append(("k", "Last heard %s ago%s." % (_ago(r["last"]), (" by Node " + r["node"]) if r.get("node") else ""),
                     None))
        if r.get("mac"):
            for line in mac_facts(r["mac"]):
                rows.append(("t", line, None))
        rows.append(self._lesson_action("Trackers and being followed"))
        rows.append(self._lesson_action("Bluetooth Classic vs BLE"))
        self.open_detail(r["label"], rows)

    def explain_radios(self):
        hub = self.m
        rows = []
        for l in hub.links():
            where = ("Cap LoRa-1262" if l is hub.cap else
                     "Terminus (home server, over Tailscale)" if l is getattr(hub, "terminus", None) else
                     "USB %s (%s)" % (l.label, os.path.basename(l.port)))
            rows.append(("h", where, None))
            net = NETS.get(l.net, "not known yet")
            rows.append(("k", "Network: %s.  Status: %s." % (net, l.state), None))
            if l.state == "connected":
                rows.append(("k", "Name on the mesh: %s.  Heard: %d." % (l.my_name or "?", l.node_count()), None))
            if l.err and l.state != "connected":
                rows.append(("t", l.err, None))
            if l is getattr(hub, "terminus", None):
                via_t = self.cfg.get("lora_route") == "terminus"
                rows.append(("k", "Route: %s (R in the Terminus chat changes it)." % (
                    "always through Terminus" if via_t else "own radio first"), None))
                rows.append(("t", "Messages go out from Terminus's radio, as Terminus. Otherwise it's "
                             "used only when the cap is off and no USB board is on MeshCore.", None))
                continue
            if l is not hub.cap and l.state != "connected":
                rows.append(("a", "Check this board's firmware again",
                             lambda l=l: (setattr(l, "net", ""), setattr(l, "lost", True),
                                          setattr(self, "view", "settings"))))
        if not hub.usb:
            rows.append(("t", "No USB LoRa boards found. Plug a XIAO (ESP32-S3 or nRF52840) with a "
                         "Wio-SX1262 into the Cardputer's USB port.", None))
        rows.append(("h", "How it works", None))
        rows.append(("t", "Each radio is on one network. The chat shows one network at a time; TAB "
                     "flips instantly when another radio is already on the other network (✓). "
                     "Otherwise the cap switches, which takes about 10 seconds.", None))
        rows.append(("t", "USB boards need Meshtastic firmware, or MeshCore's 'Companion USB' "
                     "firmware. Flash them from flasher.meshtastic.org or flasher.meshcore.co.uk "
                     "on a computer with Chrome.", None))
        rows.append(self._lesson_action("LoRa and mesh chat"))
        self.open_detail("LoRa radios", rows, back="settings")

    def explain_plane(self, p):
        rows = [("h", "What it is", None)]
        cat = {"A1": "a light plane", "A2": "a small plane", "A3": "a large airliner-size plane",
               "A4": "a large plane (757-size)", "A5": "a heavy jet", "A6": "a fast, high-performance plane",
               "A7": "a helicopter", "B1": "a glider", "B2": "a balloon or blimp", "B4": "an ultralight",
               "B6": "a drone", "C1": "an emergency vehicle on the ground"}.get(p.get("category") or "", "an aircraft")
        rows.append(("t", "%s is %s, heard on %s." % (p["callsign"] or "This aircraft", cat,
                     "978 MHz UAT" if p.get("src") == "UAT" else "1090 MHz ADS-B"), None))
        rows.append(("k", "ICAO address %s: a permanent ID assigned to this airframe." % p["icao"].upper(), None))
        if p["alt_ft"] is not None:
            rows.append(("k", "Altitude %s." % ("on the ground" if p["alt_ft"] == 0 else "%d ft" % p["alt_ft"]), None))
        if p["speed_kt"] is not None:
            rows.append(("k", "Speed %d knots (%d mph)." % (p["speed_kt"], p["speed_kt"] * 1.15078), None))
        if p["heading"] is not None:
            dirs = ["north", "northeast", "east", "southeast", "south", "southwest", "west", "northwest"]
            rows.append(("k", "Heading %d°, flying %s." % (p["heading"], dirs[int(((p["heading"] + 22.5) % 360) // 45)]),
                         None))
        if p["dist_km"] is not None:
            rows.append(("k", "%.1f miles from you." % (p["dist_km"] * 0.621371), None))
        elif p["lat"] is None:
            rows.append(("t", "No position yet. Some planes only send altitude and ID.", None))
        if p["squawk"]:
            meaning = EMERGENCY_SQUAWKS.get(p["squawk"])
            if not meaning and p["squawk"] == "1200":
                meaning = "flying VFR, not talking to air traffic control"
            rows.append(("k", "Squawk %s%s." % (p["squawk"], (": " + meaning) if meaning else ", assigned by ATC"), None))
        rows.append(self._lesson_action("ADS-B and UAT (aircraft)"))
        self.open_detail(p["callsign"] or p["icao"].upper(), rows)

    def explain_screen(self, sc):
        rows = []
        if sc == 0:
            rows.append(("a", "Stop scanning" if self.b.running_cmd else "Start scanning",
                         lambda: (self._screen_key("space"), setattr(self, "view", None))))
            rows.append(("a", "Choose scan mode", self._open_mode_menu))
            rows.append(("h", "This screen", None))
            rows.append(("t", "Counts of everything the Biscuit has heard since Gravy started. "
                         "'Nodes live' are Biscuit Nodes reporting in.", None))
        elif sc == 3:
            b = self.b
            rows.append(("a", "Refresh health", lambda: (self._screen_key("r"), setattr(self, "view", None))))
            rows.append(("a", "Show %s" % ("health" if self.health_nodes else "Node list"),
                         lambda: (self._screen_key("v"), setattr(self, "view", None))))
            if b.ota_active:
                rows.append(("a", "Cancel firmware update",
                             lambda: (self._screen_key("c", "C"), setattr(self, "view", None))))
            else:
                rows.append(("a", "Update Biscuit firmware", self._open_ota))
            rows.append(("h", "Bluetooth link", None))
            rows.append(("k", "Connected %d times, dropped %d times this session." % (b.connects, b.drops), None))
            for t, txt in reversed(b.link_log[-6:]):
                rows.append(("t", "%s  %s" % (datetime.fromtimestamp(t).strftime("%H:%M:%S"), txt), None))
            w = getattr(self, "wifictl", None)
            if w is not None:
                rows.append(("k", "Cardputer Wi-Fi is %s (setting: %s)." % ("on" if w.is_on() else "off",
                                                                         WIFI_LABEL[w.mode]), None))
            rows.append(("t", "The Cardputer's Wi-Fi and Bluetooth share one radio chip. A busy Wi-Fi link "
                         "can starve Bluetooth and the Pro drops with 'Connection Timeout'. Settings > "
                         "Cardputer Wi-Fi can switch Wi-Fi off while Gravy runs; uploads turn it back on "
                         "for a moment.", None))
        elif sc == 4:
            rows.append(("a", "Add a privacy zone here (300 m)",
                         lambda: (self._screen_key("z", "Z"), setattr(self, "view", None))))
            rows.append(("a", "Remove the zone I'm in",
                         lambda: (self._screen_key("x", "X"), setattr(self, "view", None))))
            rows.append(("h", "Privacy zones", None))
            rows.append(("t", "Nothing found inside a zone is written to your logs, so home and work never "
                         "get uploaded.", None))
        elif sc == 6:
            rows.append(("a", "Upload new logs to both sites",
                         lambda: (self._screen_key("u", "U"), setattr(self, "view", None))))
            rows.append(("a", "WiGLE only", lambda: (self._screen_key("w", "W"), setattr(self, "view", None))))
            rows.append(("a", "WDGWars only", lambda: (self._screen_key("d", "D"), setattr(self, "view", None))))
            rows.append(("a", "Enter upload keys", self._open_keys))
        elif sc == 9:
            rows.append(("a", "Stop the hunt", lambda: (self._screen_key("f", "F"), self.go_home())))
            rows.append(("h", "Fox hunting", None))
            rows.append(("t", "Walk slowly and turn around. The number and the clicks go up as you get "
                         "closer. Your body blocks signal, so hold the Cardputer out in front.", None))
        elif sc == 13:
            rows.append(("a", "Map roads: download or delete", self.explain_maps))
        elif sc == 7:
            rows.append(("h", "Radar", None))
            rows.append(("t", "Each new device pops up as a blip. Closer to the middle = stronger signal. "
                         "Blue WiFi, green Bluetooth, purple Node finds, red Flock.", None))
        title = self.SCREENS[sc]
        lesson = SCREEN_LESSON.get(sc)
        if sc == 11:
            lesson = RADIO_LESSON.get(self.rpage, lesson)
        if lesson:
            rows.append(("h", "Learn", None))
            rows += self.lesson_rows(lesson)
            rows.append(self._lesson_action(lesson))
        self.open_detail(title, rows, back=None)

    # ---- keys
    def key(self, name, ch, loop, biscuit):
        if name == "quit":                     # ESC held down
            return False
        if time.time() - self.start < SPLASH_LEN:      # any key skips the start screen
            self.start = 0
            return True
        self._loop, self._bis = loop, biscuit
        self.cycle_t = time.time()
        if not self._typing() and name in ARROW_LETTERS and ch == name:   # plain f z x c = arrows
            name, ch = ARROW_LETTERS[name], None
        if name == "q" and ch == "q" and not self._typing():
            return False
        if self.view == "detail":
            return self._detail_key(name)
        if self.view in ("home", "settings", "learn", "contacts", "nodes"):
            return self._list_view_key(name, ch)
        # ---- on a screen
        if self.menu:
            if name == "right":
                name = "enter"
            elif name in ("left", "esc"):
                self.menu = False
                if self.menu_from_home:
                    self.menu_from_home = False
                    self.view = "home"
                return True
            r = self._key_screen(name, ch, loop, biscuit)
            if not self.menu and self.menu_from_home:     # picked one
                self.menu_from_home = False
                self.view = "home"
            return r
        if self._typing():
            if self.screen == 5 and self.emoji_sel is not None:
                return self.emoji_key(name, ch)
            if self.screen == 5 and (name == "esc" or (name == "left" and not self.compose)):
                if self.dm_peer:
                    self.dm_peer = None
                    self.view = "contacts"
                else:
                    self.go_home()
                return True
            if self.screen == 5 and ch == "@" and not self.compose and not self.dm_peer:
                self._open_contacts()
                return True
            return self._key_screen(name, ch, loop, biscuit)
        if name == "?":
            self.explain_screen(self.screen)
            return True
        if self.screen == 11:                          # Radio: left/right flip pages
            if name == "right":
                self.rpage = (self.rpage + 1) % len(self.RADIO_PAGES)
                self.sel = 0
                return True
            if name == "left" and self.rpage > 0:
                self.rpage -= 1
                self.sel = 0
                return True
        if self.screen == self.MAP_SCREEN:
            if self.map_key(name):
                return True
            if name in ("left", "esc", "backspace"):
                self.map_focus = None
        if self.screen == 12 and name == "right":      # Sounds: change the voice
            return self._key_screen("enter", None, loop, biscuit)
        if name in ("left", "esc", "backspace"):
            self.go_home()
            return True
        if name in ("right", "enter") and self.screen != 11 and not (self.screen == 12 and name == "enter"):
            self.explain_selected()
            return True
        return self._key_screen(name, ch, loop, biscuit)

    def _list_view_key(self, name, ch):
        if self.view == "home":
            items, attr = self.home_items(), "home_sel"
        elif self.view == "nodes":
            items, attr = self.node_items(), "nodes_sel"
            if not items:
                if name in ("left", "esc", "backspace"):
                    self.view = "home"
                return True
        elif self.view == "contacts":
            items, attr = self.contact_items(), "contacts_sel"
            if not items:
                if name in ("left", "esc", "backspace"):
                    self.view = "home"
                return True
        elif self.view == "settings":
            items, attr = self.settings_items(), "set_sel"
        else:
            items, attr = [(t, "", None) for t, _ in LESSONS], "learn_sel"
        n = len(items)
        sel = max(0, min(getattr(self, attr), n - 1))
        if name in ("up", ";"):
            setattr(self, attr, (sel - 1) % n)
        elif name in ("down", "."):
            setattr(self, attr, (sel + 1) % n)
        elif name == ",":
            setattr(self, attr, max(0, sel - 8))
        elif name == "/":
            setattr(self, attr, min(n - 1, sel + 8))
        elif name in ("right", "enter"):
            if self.view == "learn":
                self.open_lesson(LESSONS[sel][0], "learn")
                return True
            act = items[sel][-1]
            if act and act() == "quit":
                return False
        elif name in ("left", "esc", "backspace"):
            if self.view != "home":
                self.view = "home"
        elif name == "?":
            self.view = "learn"
        else:                                           # number keys and letter shortcuts still work
            before = self.screen
            r = self._key_screen(name, ch, self._loop, self._bis)
            if self.screen != before or name in "1234567890":
                self.view = None
            return r
        return True

    def _detail_key(self, name):
        dt = self.detail
        if dt.get("lines") is None:            # a key arrived before the page was first drawn
            self.draw_detail(ImageDraw.Draw(Image.new("RGB", (W, H), BG)))
        lines = dt.get("lines") or []
        n = max(1, len(lines))
        if name in ("up", ";"):
            dt["sel"] = max(0, dt["sel"] - 1)
        elif name in ("down", "."):
            dt["sel"] = min(n - 1, dt["sel"] + 1)
        elif name == ",":
            dt["sel"] = max(0, dt["sel"] - 8)
        elif name == "/":
            dt["sel"] = min(n - 1, dt["sel"] + 8)
        elif name in ("right", "enter"):
            if lines and lines[dt["sel"]][2]:
                act = lines[dt["sel"]][2]
                self.view = None                 # most actions land on a screen...
                r = act()                        # ...the ones that open a lesson or list set their own view
                if r == "quit":
                    return False
                if self.view is None and self.detail is dt:
                    self.detail = None
        elif name in ("left", "esc", "backspace"):
            back = dt["back"]
            self.detail = None
            if isinstance(back, tuple) and back[0] == "detail":
                self.detail = back[1]
                self.view = "detail"
            else:
                self.view = back
        return True

    # ---- drawing
    def _hacker(self):
        return THEME.get("HACKER", False)

    def _title(self, d, text, cmd=None):
        if self._hacker():
            self.text(d, (6, 20), "root@gravy:~$ " + (cmd or text.lower()), self.f10b, ACC)
        else:
            self.text(d, (6, 20), text, self.f10b, ACC)

    def _draw_rows(self, d, items, sel, y0=35, rh=13):
        rh = self.R(rh)
        rows = (H - 16 - y0) // rh
        top = max(0, min(sel - rows // 2, len(items) - rows))
        for i, it in enumerate(items[top:top + rows]):
            idx = top + i
            y = y0 + i * rh
            label, right = it[0], it[1]
            col = it[2] if len(it) > 3 and isinstance(it[2], tuple) else DIM
            if idx == sel:
                d.rectangle([0, y - 1, W, y + rh - 2], fill=SEL)
                mark = ">" if self._hacker() else "▸"
                self.text(d, (4, y), mark, self.f10b, ACC)
                cursor = "_" if self._hacker() and int(time.time() * 2) % 2 else ""
                self.text(d, (14, y), label + cursor, self.f10b, TXT)
            else:
                self.text(d, (14, y), label, self.f10, TXT)
            if right:
                self.text(d, (W - 8, y), self.fit(d, right, self.f9, 120), self.f9, col, "ra")
        if len(items) > rows:
            frac = top / max(1, len(items) - rows)
            yy = y0 + int(frac * (rows * rh - 14))
            d.rectangle([W - 3, yy, W - 1, yy + 14], fill=DIM)

    def draw_home(self, d):
        self._title(d, "Gravy", "./gravy --menu")
        items = self.home_items()
        self.home_sel = max(0, min(self.home_sel, len(items) - 1))
        self._draw_rows(d, items, self.home_sel)

    def draw_contacts(self, d):
        net = NETS.get(self.m.net, "LoRa")
        self._title(d, "Direct messages · %s" % net, "ls ~/dm/%s" % self.m.net)
        items = self.contact_items()
        if not items:
            lines = ["No one to message yet.", "",
                     "People show up here when your radio hears their advert (MeshCore) or their "
                     "node info (Meshtastic). Ask them to send an advert, or send /advert in the "
                     "public chat so they can find you.", "",
                     "Both of you need each other in contacts before a DM can get through."]
            self.paras(d, 8, 36, lines, self.f10b, TXT)
            return
        self.contacts_sel = max(0, min(self.contacts_sel, len(items) - 1))
        self._draw_rows(d, items, self.contacts_sel)

    def draw_nodes(self, d):
        net = NETS.get(self.m.net, "LoRa")
        self._title(d, "Mesh nodes · %s" % net, "nmap --mesh %s" % self.m.net)
        items = self.node_items()
        if not items:
            self.paras(d, 8, 36, ["No nodes heard yet.", "",
                                  "Nodes show up when your radio hears them. The ones sharing a "
                                  "location show how far away they are and which way."], self.f10b, TXT)
            return
        self.nodes_sel = max(0, min(self.nodes_sel, len(items) - 1))
        self._draw_rows(d, items, self.nodes_sel)

    def draw_settings(self, d):
        self._title(d, "Settings", "nano gravy.conf")
        items = [(a, b, DIM, c) for a, b, c in self.settings_items()]
        self.set_sel = max(0, min(self.set_sel, len(items) - 1))
        self._draw_rows(d, items, self.set_sel)

    def draw_learn(self, d):
        self._title(d, "Learn about signals", "man signals")
        items = [("%2d  %s" % (i + 1, t), "", DIM, None) for i, (t, _) in enumerate(LESSONS)]
        self.learn_sel = max(0, min(self.learn_sel, len(items) - 1))
        self._draw_rows(d, items, self.learn_sel)

    def draw_detail(self, d):
        dt = self.detail
        if dt["lines"] is None:                       # wrap once, the first time it's shown
            lines = []
            width = W - 22
            for kind, text, act in dt["rows"]:
                if kind == "h":
                    lines.append(("h", text, None))
                elif kind == "a":
                    lines.append(("a", ("$ " if self._hacker() else "▶ ") + text, act))
                else:
                    f = self.f9
                    for j, ln in enumerate(self.wrap(d, text, f, width)):
                        lines.append((kind, ln, None))
            dt["lines"] = lines
            first_act = next((i for i, l in enumerate(lines) if l[2]), 0)
            dt["sel"] = first_act if first_act < 8 else 0    # don't open scrolled to the bottom
        title = self.fit(d, dt["title"], self.f10b, W - 120)
        self._title(d, title, "explain " + title.lower().replace(" ", "_")[:24])
        lines = dt["lines"]
        y0, rh = 34, self.R(11)
        rows = (H - 16 - y0) // rh
        sel = dt["sel"]
        if sel < dt["top"]:
            dt["top"] = sel
        elif sel >= dt["top"] + rows:
            dt["top"] = sel - rows + 1
        top = dt["top"]
        for i, (kind, text, act) in enumerate(lines[top:top + rows]):
            y = y0 + i * rh
            if top + i == sel:
                d.rectangle([0, y - 1, W, y + rh - 1], fill=SEL)
            if kind == "h":
                self.text(d, (6, y), text.upper() if self._hacker() else text, self.f10b, ACC)
            elif kind == "a":
                self.text(d, (10, y), text, self.f10b if top + i == sel else self.f10, GOOD)
            elif kind == "k":
                self.text(d, (10, y), text, self.f9, TXT)
            else:
                self.text(d, (10, y), text, self.f9, DIM if not self._hacker() else TXT)
        if len(lines) > rows:
            frac = top / max(1, len(lines) - rows)
            yy = y0 + int(frac * (rows * rh - 14))
            d.rectangle([W - 3, yy, W - 1, yy + 14], fill=DIM)

    def nav_hint(self):
        """Bottom-bar hint for the arrow-key interface, or None to use the screen's own."""
        if self.view == "home":
            return "↑↓ pick   → open   Q quit"
        if self.view in ("settings", "learn"):
            return "↑↓ pick   → open   ← back"
        if self.view == "contacts":
            return "↑↓ pick   → message   ← back"
        if self.view == "nodes":
            return "↑↓ pick   → details   ← back"
        if self.view == "detail":
            lines = (self.detail or {}).get("lines") or []
            sel = (self.detail or {}).get("sel", 0)
            if lines and sel < len(lines) and lines[sel][2]:
                return "↑↓ scroll   → do it   ← back"
            return "↑↓ scroll   ← back"
        if self.menu:
            return "↑↓ pick   → choose   ← back"
        if self.screen == 5:
            if self.dm_peer:
                return "ENTER send  ESC back"
            return "ENTER send  @ DM  TAB net  ESC"
        if self._typing():
            return None
        if self.screen in (1, 2, 8):
            return "↑↓ pick   → explain   ← back"
        if self.screen == 10:
            return "↑↓ pick   → explain   ← back"
        if self.screen == 11:
            extra = {0: "ENTER job", 1: "L listen", 5: "ENTER tune  L mute", 6: "↑↓ band"}.get(self.rpage, "↑↓ scroll")
            return "←→ page  %s  ? learn" % extra
        if self.screen == 12:
            return "↑↓ pick  → voice  , / vol  ← back"
        if self.screen == self.MAP_SCREEN:
            return "↑↓ zoom   → show   ← back"
        return "→ actions & learn   ← back"

    # ---- map screen
    MAP_SCREEN = 13

    def map_init(self):
        self.map_zoom = int(self.cfg.get("map_zoom", 3))
        self.map_layer = 0
        self.map_focus = None          # contact key to centre on instead of you
        self.trail = []                # [(lat, lon)] your recent path
        self._trail_t = 0.0
        self._last_fix = None
        self._map_base = None          # cached roads picture: (key, image, anchor lat, lon)
        self.roads = RoadMap()

    def map_tick(self):
        """Once a second: remember where you've been, keep the screen awake while driving on the map."""
        fx = self.g.snapshot()
        now = time.time()
        if fx.valid:
            self._last_fix = (fx.lat, fx.lon)
            if now - self._trail_t > 4 and (not self.trail or meters(self.trail[-1][0], self.trail[-1][1],
                                                                       fx.lat, fx.lon) > 12):
                self._trail_t = now
                self.trail.append((fx.lat, fx.lon))
                del self.trail[:-900]
            if self.screen == self.MAP_SCREEN and self.view is None and fx.speed_kmh > 8:
                self.last_input = now      # driving with the map up: don't let the screen go dark

    def map_center(self):
        """(lat, lon, what) for the middle of the map."""
        cs = self.m.contacts() if hasattr(self.m, "contacts") else []
        if self.map_focus:
            for c in cs:
                if c["key"] == self.map_focus and c.get("lat"):
                    return c["lat"], c["lon"], c["name"]
        fx = self.g.snapshot()
        if fx.valid:
            return fx.lat, fx.lon, "you"
        if self._last_fix:
            return self._last_fix[0], self._last_fix[1], "last GPS fix"
        for c in cs:
            if c.get("lat"):
                return c["lat"], c["lon"], c["name"]
        with self.s.lock:
            spots = [s.spots[-1] for s in list(self.s.wifi.values()) + list(self.s.bt.values()) if s.spots]
        if spots:
            sp = max(spots, key=lambda p: p[2])
            return sp[0], sp[1], "latest find"
        info = self.roads.info
        if info.get("lat"):
            return info["lat"], info["lon"], "map area"
        return None

    def _course(self):
        if len(self.trail) < 2:
            return None
        a, b = self.trail[-2], self.trail[-1]
        if meters(a[0], a[1], b[0], b[1]) < 12:
            return None
        return bearing_deg(a[0], a[1], b[0], b[1])

    @staticmethod
    def _nice_dist(m):
        """Round a distance to a nice ring/scale size and label it (miles / feet)."""
        steps = [15.24, 30.48, 76.2, 152.4, 304.8, 402.3, 804.7, 1609.3, 3218.7, 8046.7, 16093.4, 32186.9, 80467.2]
        best = min(steps, key=lambda s: abs(s - m))
        ft = best / 0.3048
        return best, ("%d ft" % round(ft) if ft < 1000 else
                      ("%g mi" % round(best / 1609.34, 2)).replace("0.", "."))

    def _road_colors(self):
        def mix(a, b, f):
            return tuple(int(x * f + y * (1 - f)) for x, y in zip(a, b))
        return {0: ACC, 1: TXT, 2: mix(TXT, BG, 0.6), 3: DIM, 4: mix(DIM, BG, 0.55), 5: mix(DIM, BG, 0.35)}

    def map_view(self, d):
        y0, mh = 18, H - 18 - 14
        img = d._image
        c = self.map_center()
        if c is None:
            self.paras(d, 10, 30, ["Map", "", "Nothing to show yet. The map needs a GPS fix, a mesh node with a "
                                   "location, or Biscuit finds logged with GPS.", "",
                                   "Roads: Settings > Map roads downloads them for your area."])
            return
        clat, clon, what = c
        mpp = MAP_ZOOMS[max(0, min(self.map_zoom, len(MAP_ZOOMS) - 1))]
        kx = M_PER_DEG_LON * math.cos(math.radians(clat)) / mpp
        ky = M_PER_DEG_LAT / mpp
        cx, cy = W / 2, mh / 2

        def px(lat, lon):
            return cx + (lon - clon) * kx, y0 + cy - (lat - clat) * ky

        # roads: drawn into a picture twice the screen size, reused until you move far enough
        labels, towns = [], []
        if self.roads.has_data():
            base = self._map_base
            key = (mpp, self.theme, len(self.roads.ways))
            ok = False
            if base and base[0] == key:
                dx = (clon - base[2]) * kx
                dy = (base[1] - clat) * ky
                ok = abs(dx) < W / 2 - 4 and abs(dy) < mh / 2 - 4
            if not ok:
                big = Image.new("RGB", (W * 2, mh * 2), BG)
                bd = ImageDraw.Draw(big)
                lab, twn = self.roads.draw(bd, W, mh, clat, clon, mpp, W * 2, mh * 2, self._road_colors())
                self._map_base = base = (key, clat, clon, big, lab, twn)
                dx = dy = 0
            _k, alat, alon, big, lab, twn = base
            ox, oy = int(round(W / 2 + dx)), int(round(mh / 2 + dy))
            img.paste(big.crop((ox, oy, ox + W, oy + mh)), (0, y0))
            labels = [((x - ox, y - oy + y0), t) for (x, y), t in lab]
            towns = [(x - ox, y - oy + y0, n, k) for x, y, n, k in twn]
        fx = self.g.snapshot()
        # distance rings around you
        if fx.valid:
            ux, uy = px(fx.lat, fx.lon)
            ring_m, ring_lbl = self._nice_dist(mpp * 45)
            for i in (1, 2, 3):
                r = ring_m * i / mpp
                d.ellipse([ux - r, uy - r, ux + r, uy + r], outline=OFF)
            self.text(d, (ux + ring_m / mpp + 2, uy - 6), ring_lbl, self.f9, OFF)
        # your path
        if len(self.trail) > 1:
            d.line([px(a, b) for a, b in self.trail[-300:]], fill=ACC, width=1)
        layer = MAP_LAYERS[self.map_layer]
        # Biscuit finds
        if layer in ("Everything", "Biscuit finds"):
            with self.s.lock:
                finds = [(s, "wifi") for s in self.s.wifi.values() if s.spots] + \
                        [(s, "bt") for s in self.s.bt.values() if s.spots]
                flock = dict(self.s.flock)
            drawn = 0
            for s, kind in sorted(finds, key=lambda f: f[0].last)[-700:]:
                x, y = px(s.spots[-1][0], s.spots[-1][1])
                if not (0 <= x < W and y0 <= y < y0 + mh):
                    continue
                if s.tag or s.mac in flock:
                    d.rectangle([x - 2, y - 2, x + 2, y + 2], fill=BAD if s.mac in flock else WARN)
                else:
                    col = BLUE if kind == "wifi" else GOOD
                    d.rectangle([x - 1, y - 1, x, y], fill=col)
                drawn += 1
        for (x, y), t in labels:
            self.text(d, (x, y), t, self.f9, DIM, "mm")
        for x, y, name, kind in towns:
            f = self.f10b if kind in ("city", "town") else self.f9
            self.text(d, (x, y), name, f, TXT if kind in ("city", "town") else DIM, "mm")
        # mesh nodes
        if layer in ("Everything", "Mesh nodes"):
            for cn in (self.m.contacts() if hasattr(self.m, "contacts") else []):
                if not cn.get("lat"):
                    continue
                x, y = px(cn["lat"], cn["lon"])
                edge = not (4 <= x < W - 4 and y0 + 4 <= y < y0 + mh - 4)
                if edge:                               # off screen: pin it to the edge, pointing that way
                    x, y = min(W - 6, max(5, x)), min(y0 + mh - 6, max(y0 + 5, y))
                focus = cn["key"] == self.map_focus
                col = ACC if focus else NODEC
                d.polygon([(x, y - 4), (x + 4, y), (x, y + 4), (x - 4, y)], fill=col, outline=BG)
                lx = x + 6 if x < W - 70 else x - 6
                self.text(d, (lx, y - 6), self.fit(d, cn["name"], self.f9, 80), self.f9, col,
                          "la" if x < W - 70 else "ra")
        # you
        if fx.valid:
            ux, uy = px(fx.lat, fx.lon)
            crs = self._course()
            if crs is not None:
                a = math.radians(crs)
                pts = [(ux + 7 * math.sin(a), uy - 7 * math.cos(a)),
                       (ux + 5 * math.sin(a + 2.5), uy - 5 * math.cos(a + 2.5)),
                       (ux + 5 * math.sin(a - 2.5), uy - 5 * math.cos(a - 2.5))]
                d.polygon(pts, fill=ACC, outline=BG)
            else:
                d.ellipse([ux - 4, uy - 4, ux + 4, uy + 4], fill=ACC, outline=BG)
        # heads-up text
        top = "Map · %s" % (what if what != "you" else ("%d mph" % (fx.speed_kmh * 0.621371)
                                                         if fx.speed_kmh > 3 else "you"))
        self.text(d, (4, y0 + 2), top, self.f9, TXT)
        self.text(d, (W - 4, y0 + 2), layer, self.f9, DIM, "ra")
        bar_m, bar_lbl = self._nice_dist(mpp * 60)
        bl = bar_m / mpp
        by = y0 + mh - 6
        d.line([6, by, 6 + bl, by], fill=TXT, width=2)
        d.line([6, by - 3, 6, by], fill=TXT)
        d.line([6 + bl, by - 3, 6 + bl, by], fill=TXT)
        self.text(d, (10 + bl, by - 9), bar_lbl, self.f9, TXT)
        if self.roads.has_data():
            self.text(d, (W - 4, by - 9), "© OpenStreetMap", self.f9, OFF, "ra")
        elif self.roads.busy or self.roads.status:
            self.text(d, (W - 4, by - 9), self.fit(d, self.roads.status, self.f9, 200), self.f9, WARN, "ra")
        else:
            self.text(d, (W - 4, by - 9), "no roads: Settings > Map roads", self.f9, OFF, "ra")
        if not fx.valid:
            self.text(d, (4, y0 + 14), "no GPS fix", self.f9, WARN)

    def map_key(self, name):
        if name in ("up", ";", "=", "+"):
            self.map_zoom = max(0, self.map_zoom - 1)
        elif name in ("down", ".", "-"):
            self.map_zoom = min(len(MAP_ZOOMS) - 1, self.map_zoom + 1)
        elif name in ("right", "enter"):
            self.map_layer = (self.map_layer + 1) % len(MAP_LAYERS)
            self.toast = ("Showing: %s" % MAP_LAYERS[self.map_layer], time.time())
            return True
        else:
            return False
        self.cfg["map_zoom"] = self.map_zoom
        mpp = MAP_ZOOMS[self.map_zoom]
        self.toast = ("Zoom: %s across" % self._nice_dist(mpp * W)[1], time.time())
        return True

    def explain_maps(self):
        rows = []
        r = self.roads
        c = self.map_center()
        if r.busy:
            rows.append(("k", r.status or "Downloading...", None))
            rows.append(("t", "Overpass is a free, shared service and it queues requests when busy, so each "
                         "piece can take a minute or more. You can leave this page; it keeps going.", None))
        if c:
            for miles in (1, 5, 10, 20):
                how = {1: "fastest, a test", 5: "about a minute", 10: "a few minutes", 20: "slowest"}[miles]
                rows.append(("a", "Roads within %d mile%s of %s (%s)" % (miles, "" if miles == 1 else "s",
                                                                       "you" if c[2] == "you" else c[2], how),
                             lambda miles=miles, c=c: (r.download(c[0], c[1], miles * 1.609,
                                                                  getattr(self, "wifictl", None)),
                                                       setattr(self, "toast", ("Downloading roads...", time.time())),
                                                       self._open_screen(self.MAP_SCREEN))))
        else:
            rows.append(("t", "Gravy needs a position first: a GPS fix, or a mesh node or Biscuit find with "
                         "a location.", None))
        if r.has_data():
            info = r.info
            rows.append(("a", "Delete the downloaded roads", lambda: (r.delete(), setattr(self, "view", "settings"))))
            rows.append(("h", "Downloaded", None))
            rows.append(("k", "%d roads and %d towns within %d miles of %.3f, %.3f, saved %s." % (
                info.get("roads", 0), info.get("places", 0), round(info.get("radius_km", 0) / 1.609),
                info.get("lat", 0), info.get("lon", 0),
                datetime.fromtimestamp(info.get("t", 0)).strftime("%b %d")), None))
        elif r.status and not r.busy:
            rows.append(("k", r.status, None))
        rows.append(("h", "How the map works", None))
        rows.append(("t", "Gravy downloads the road data for your area once (from OpenStreetMap, through the "
                     "Overpass service) and draws the roads itself, so the map works offline in the car. "
                     "It needs internet only for the download; Wi-Fi is turned on just for that.", None))
        rows.append(("t", "OpenStreetMap doesn't allow apps to save its map pictures for offline use, which "
                     "is why Gravy uses the road data instead. Map data © OpenStreetMap contributors.", None))
        rows.append(("t", "On the map: up/down zoom, right switches what's shown (everything, mesh nodes, "
                     "Biscuit finds, roads only). Blue dots are WiFi finds, green Bluetooth, yellow "
                     "flagged devices, red Flock cameras, purple diamonds mesh nodes, the gold arrow is you.",
                     None))
        self.open_detail("Map roads", rows, back="settings")

    # ---- code rain behind everything (Hacker / Matrix themes)
    def rain_on(self):
        if self.view is None and self.screen == getattr(self, "MAP_SCREEN", -1):
            return False                       # the map is busy enough
        return THEME.get("RAIN", False) and self.cfg.get("rain", True)

    def _rain_glyphs(self):
        if self._glyphs is not None and self._glyphs[0] == self.theme:
            return self._glyphs[1]
        import numpy as np
        f = font(9, mono=True)
        chars = "0123456789ABCDEFXZ<>/\\|=+*$#@%&"
        tiles = []
        for c in chars:
            im = Image.new("L", (6, 9), 0)
            ImageDraw.Draw(im).text((0, -1), c, font=f, fill=255)
            tiles.append(np.asarray(im, dtype=np.float32) / 255.0)
        self._glyphs = (self.theme, tiles)
        return tiles

    def rain_layer(self):
        import numpy as np
        import random
        tiles = self._rain_glyphs()
        cols = W // 6
        now = time.time()
        if self._drops is None or len(self._drops) != cols:
            self._drops = [[random.uniform(-H, H), random.uniform(25, 70), random.randint(5, 12),
                            [random.randrange(len(tiles)) for _ in range(20)]] for _ in range(cols)]
            self._rain_t = now
        dt = min(0.5, now - self._rain_t)
        self._rain_t = now
        base = np.array(THEME.get("RAIN_RGB", (0, 255, 90)), dtype=np.float32)
        layer = np.zeros((H, W, 3), dtype=np.float32)
        for x, dr in enumerate(self._drops):
            dr[0] += dr[1] * dt
            if dr[0] - dr[2] * 9 > H:
                dr[0] = random.uniform(-60, 0)
                dr[1] = random.uniform(25, 70)
                dr[2] = random.randint(5, 12)
            if random.random() < 0.15:
                dr[3][random.randrange(20)] = random.randrange(len(tiles))
            head = int(dr[0] // 9)
            for j in range(dr[2]):
                yy = (head - j) * 9
                if yy < 0 or yy + 9 > H:
                    continue
                g = tiles[dr[3][(head - j) % 20]]
                b = THEME.get("RAIN_LEVEL", 0.32) * (1.0 - j / dr[2])
                if j == 0:
                    b = min(1.0, b * 1.8)
                layer[yy:yy + 9, x * 6:x * 6 + 6] += g[:, :, None] * base * b
        return np.clip(layer, 0, 255).astype(np.uint8)

    def add_rain(self, img):
        """Show the rain only where the screen is empty background, so text stays readable."""
        import numpy as np
        a = np.array(img)
        mask = np.all(a == BG, axis=2) | np.all(a == STRIPE, axis=2)
        r = self.rain_layer()
        a[mask] = np.maximum(a[mask], r[mask])
        return Image.fromarray(a)


class UI(NavMixin):
    SCREENS = ["Dash", "WiFi", "BT", "Pro", "GPS", "LoRa", "Upload", "Radar", "Alerts", "Hunt", "Sky", "Radio",
               "Sounds", "Map"]
    TABS = ["D", "W", "B", "P", "G", "L", "U", "R", "A", "H", "✈", "S", "♪", "M"]
    RADIO_PAGES = ["Dongles", "Weather", "Sensors", "APRS", "Balloons", "Airband", "Spectrum"]
    KEY_FIELDS = [("wigle_api_name", "WiGLE API name"), ("wigle_api_token", "WiGLE API token"),
                  ("wdgwars_key", "WDGWars API key")]

    def __init__(self, biscuit, store, gps, mesh, cfg, uploader=None, sound=None, adsb=None, sdr=None):
        self.b, self.s, self.g, self.m, self.cfg = biscuit, store, gps, mesh, cfg
        self.adsb = adsb
        self.sdr = sdr
        self.rpage = 0
        self.spec_hunt = False
        self.fix_serials = False
        self.up = uploader or Uploader(cfg, store)
        self.snd = sound
        self.fresh_seen = 0.0
        self.msgs_seen = max([m.get("t", 0) for m in mesh.msgs] or [time.time()])
        self.counts = {"wifi": 0, "bt": 0, "flock": 0}
        self.sel = 0
        self.list_items = []
        self.health_nodes = False    # screen 4: False = Biscuit health, True = node list
        self.cycle_t = time.time()   # when the current screen was shown (auto-cycle)
        self.cycle_hold = 0.0        # extra seconds to stay (e.g. after an alert)
        self.ota_form = None         # firmware-update form while open
        self.hunt = None             # dict(mac, kind, label) while fox-hunting
        self.hunt_hist = []          # [(t, rssi)]
        self.hunt_last = 0.0
        self.hunt_tick = 0.0
        self.keyedit = None          # index of the key field being edited, or None
        self.keybuf = {}
        self.screen = 0
        self.menu = False
        self.menu_sel = 0
        self.mode = 0
        self.scroll = 0
        self.chat_scroll = 0
        self.compose = ""
        self.emoji_sel = None          # emoji picker: index into emoji_order(), or None when closed
        self.toast = ("", 0.0)
        self.start = time.time()
        self.rain = None
        if not cfg.get("seen_v018"):            # 0.18 starts everyone on the new Hacker look once
            cfg["seen_v018"] = True
            cfg["theme"] = "hacker"
            save_config(cfg)
        self.set_theme(cfg.get("theme", "hacker"))
        self._nav_init()
        self.power_init()
        self.map_init()

    def set_theme(self, name):
        if name not in THEMES:
            name = "gravy"
        self.theme = name
        apply_theme(name)
        mono = THEME["MONO"]
        sm = -1 if mono else 0      # mono fonts run wide; shave a point
        # the top and bottom bars keep normal-size text so they never overflow
        self.b9, self.b10, self.b10b = font(9 + sm, mono=mono), font(10 + sm, mono=mono), font(10 + sm, True, mono)
        up = TEXT_SIZES.get(self.cfg.get("text_size", "normal"), TEXT_SIZES["normal"])[0]
        self.f9, self.f10, self.f11 = font(9 + sm + up, mono=mono), font(10 + sm + up, mono=mono), \
            font(11 + up, mono=mono)
        self.f10b, self.f12b = font(10 + sm + up, True, mono), font(12 + up, True, mono)
        self.f20b, self.f28b = font(20 + up // 2, True, mono), font(28, True, mono)
        self.rain = None

    # ---- helpers
    def paras(self, d, x, y, lines, head_font=None, head_col=None):
        """Draw a title line then wrapped paragraphs ("" = small gap), sized for the text setting."""
        for i, t in enumerate(lines):
            if not t:
                y += self.R(13) // 2
                continue
            f = (head_font or self.f12b) if i == 0 else self.f9
            for ln in self.wrap(d, t, f, W - x - 6):
                if y > H - 16 - self.R(11):
                    return
                self.text(d, (x, y), ln, f, (head_col or ACC) if i == 0 else DIM)
                y += self.R(16) if i == 0 else self.R(12)

    def rcols(self, d, y, cols, left=20, min_label=90):
        """Draw columns packed against the right edge. cols: [(text, font, color, priority)] listed
        right-to-left; when the text is big, the least important (highest priority number) are dropped
        so the name on the left keeps at least min_label pixels. Returns the width left for the name."""
        cols = [c for c in cols if c[0]]
        gap = 6

        def width(cs):
            return sum(d.textlength(t, font=f) for t, f, _c, _p in cs) + gap * len(cs)
        while cols and W - 6 - width(cols) - left < min_label:
            worst = max(cols, key=lambda c: c[3])
            if worst[3] == 0:
                break
            cols.remove(worst)
        x = W - 6
        for t, f, c, _p in cols:
            self.text(d, (x, y), t, f, c, "ra")
            x -= d.textlength(t, font=f) + gap
        return max(30, x - left - 4)

    def R(self, rh):
        """Row height for the current text size."""
        return rh + TEXT_SIZES.get(self.cfg.get("text_size", "normal"), TEXT_SIZES["normal"])[1]

    def text(self, d, xy, s, f, c=None, anchor="la"):
        fill = TXT if c is None else c
        if not has_emoji(s):
            d.text(xy, s, font=f, fill=fill, anchor=anchor)
            return
        # Text with emoji: draw piece by piece, emoji as colour images the size of the font.
        x, y = xy
        if anchor[0] in "mr":
            w = self.tlen(d, s, f)
            x -= w if anchor[0] == "r" else w / 2
        px = self.emoji_px(f)
        try:
            asc, desc = f.getmetrics()
        except AttributeError:
            asc, desc = px, 0
        top = {"a": y, "t": y, "m": y - (asc + desc) / 2, "s": y - asc, "b": y - asc - desc,
               "d": y - asc - desc}.get(anchor[1:2], y)
        base = getattr(d, "_image", None)
        for kind, v in emoji_runs(s):
            if kind == "t":
                d.text((x, top), v, font=f, fill=fill, anchor="la")
                x += d.textlength(v, font=f)
                continue
            im = Emoji.img(v, px)
            if im is not None and base is not None:
                base.paste(im, (int(x + 1 + (px - im.width) / 2), int(top + (asc + desc - im.height) / 2)), im)
            else:
                d.rectangle([x + 2, top + 2, x + px, top + px], outline=fill)
            x += px + 2

    @staticmethod
    def emoji_px(f):
        return max(9, round(getattr(f, "size", 12) * 1.3))

    def tlen(self, d, s, f):
        """Width of text, counting emoji as images the size of the font."""
        if not has_emoji(s):
            return d.textlength(s, font=f)
        px = self.emoji_px(f)
        return sum(d.textlength(v, font=f) if k == "t" else px + 2 for k, v in emoji_runs(s))

    def fit(self, d, s, f, width):
        if self.tlen(d, s, f) <= width:
            return s
        while s and self.tlen(d, s + "…", f) > width:
            s = s[:-1]
        return s + "…"

    def wrap(self, d, s, f, width, first=None):
        lines, cur = [], ""

        def wd():
            return first if (first is not None and not lines) else width
        for word in s.split(" "):
            t = (cur + " " + word).strip()
            if self.tlen(d, t, f) <= wd():
                cur = t
                continue
            if cur or (first is not None and not lines):
                lines.append(cur)
            while self.tlen(d, word, f) > width:     # very long word
                cut = len(word)
                while cut > 1 and self.tlen(d, word[:cut], f) > width:
                    cut -= 1
                lines.append(word[:cut])
                word = word[cut:]
            cur = word
        if cur:
            lines.append(cur)
        return lines or [""]

    def bars(self, d, x, y, rssi, c):
        lvl = 4 if rssi > -55 else 3 if rssi > -67 else 2 if rssi > -78 else 1
        for i in range(4):
            h = 3 + i * 2
            d.rectangle([x + i * 3, y + 9 - h, x + i * 3 + 1, y + 9], fill=c if i < lvl else OFF)

    def code_rain(self, d, dim=False):
        import random
        cols = W // 8
        if self.rain is None:
            self.rain = [random.randint(-20, 20) for _ in range(cols)]
        chars = "0123456789ABCDEF<>/\\|=+*"
        for i in range(cols):
            head = self.rain[i]
            for j in range(8):
                y = (head - j) * 11
                if 0 <= y < H:
                    g = max(0, 255 - j * 32) // (3 if dim else 1)
                    d.text((i * 8, y), random.choice(chars), font=self.f9,
                           fill=(g // 3, g, g // 3) if j else (180 // (3 if dim else 1),) * 3)
            self.rain[i] = head + 1 if head < H // 11 + 10 else random.randint(-15, 0)

    # ---- frame
    def geiger(self):
        if self.spec_hunt and self.snd and self.sdr and self.sdr.spec.rows:
            row = self.sdr.spec.rows[-1]
            f, db = self.sdr.spec.peak()
            floor = sorted(row)[len(row) // 2]
            frac = max(0.0, min(1.0, (db - floor - 3) / 30.0))
            now = time.time()
            if frac > 0 and now - self.hunt_tick >= 1.2 - frac * 1.12:
                self.hunt_tick = now
                self.snd.play("tick")
            return
        if not self.hunt or not self.snd:
            return
        rssi, last = self._hunt_sample()
        now = time.time()
        if rssi is None or now - last > 5:
            return
        frac = max(0.0, min(1.0, (rssi + 95) / 60.0))
        interval = 1.2 - frac * 1.12              # 1.2 s far away ... 0.08 s right on top of it
        if now - self.hunt_tick >= interval:
            self.hunt_tick = now
            self.snd.play("tick")

    # ---- moving between screens
    def screen_order(self):
        """Screens [ and ] step through (Hunt only while hunting, Sky only with a receiver)."""
        out = []
        for i in range(len(self.SCREENS)):
            if i == 9 and not self.hunt:
                continue
            if i == 10 and (self.adsb is None or self.adsb.state in ("off", "no receiver")):
                continue
            out.append(i)
        return out

    def goto(self, i):
        self.screen = i
        self.list_items = []
        self.sel = 0
        self.scroll = 0
        self.cycle_t = time.time()
        self.cycle_hold = 0.0

    def step(self, d):
        order = self.screen_order()
        if self.screen not in order:
            order = sorted(order + [self.screen])
        self.goto(order[(order.index(self.screen) + d) % len(order)])

    def cycle_list(self):
        lst = [i for i in self.cfg.get("cycle_screens", []) if 0 <= i < len(self.SCREENS)]
        avail = set(self.screen_order())
        return [i for i in lst if i in avail] or [0]

    def busy_here(self):
        """Don't flip away while the user is typing or in a form."""
        return (self.menu or self.view is not None or self.keyedit is not None or self.ota_form is not None or self.fix_serials
                or (self.screen == 5 and self.compose))

    def cycle_tick(self):
        if not self.cfg.get("cycle_on") or self.busy_here():
            return
        now = time.time()
        if now - self.cycle_t >= float(self.cfg.get("cycle_seconds", 8)) + self.cycle_hold:
            lst = self.cycle_list()
            nxt = lst[(lst.index(self.screen) + 1) % len(lst)] if self.screen in lst else lst[0]
            self.goto(nxt)

    def cycle_key(self, name, ch):
        if name in ("[", "]"):
            self.step(-1 if name == "[" else 1)
            if self.cfg.get("cycle_on"):
                self.cycle_hold = 0.0
            return True
        if name == "c" and ch == "C":                     # Shift+C: in or out of the cycle
            lst = list(self.cfg.get("cycle_screens", []))
            if self.screen in lst:
                lst.remove(self.screen)
                msg = "%s left out of cycle" % self.SCREENS[self.screen]
            else:
                lst.append(self.screen)
                lst.sort()
                msg = "%s added to cycle" % self.SCREENS[self.screen]
            self.cfg["cycle_screens"] = lst
            save_config(self.cfg)
            self.toast = (msg, time.time())
            return True
        if name == "c":
            on = not self.cfg.get("cycle_on")
            self.cfg["cycle_on"] = on
            save_config(self.cfg)
            self.cycle_t = time.time()
            names = ", ".join(self.SCREENS[i] for i in self.cycle_list())
            self.toast = (("Cycling every %ds" % int(self.cfg.get("cycle_seconds", 8))) if on
                          else "Staying on %s" % self.SCREENS[self.screen], time.time())
            return True
        if self.cfg.get("cycle_on") and name in ("-", "="):
            sec = int(self.cfg.get("cycle_seconds", 8)) + (-2 if name == "-" else 2)
            self.cfg["cycle_seconds"] = max(3, min(60, sec))
            save_config(self.cfg)
            self.toast = ("Each screen %ds" % self.cfg["cycle_seconds"], time.time())
            return True
        return False

    def pump_sounds(self):
        self.geiger()
        with self.s.lock:
            new = [f for f in self.s.fresh if f[0] > self.fresh_seen]
        if new:
            self.fresh_seen = new[-1][0]
            kinds = [f[1] for f in new]
            for k in ("wifi", "bt", "flock"):
                self.counts[k] += kinds.count(k)
            self.counts["notable"] = self.counts.get("notable", 0) + sum(k.startswith("notable") for k in kinds)
            big = {"notable:police", "notable:follow", "notable:storm"}
            alarm = "storm" if "notable:storm" in kinds else "police"
            if self.cfg.get("cycle_on") and big & set(kinds) and not self.busy_here() and self.screen != 9:
                self.goto(8)                  # show the alert, and stay on it a bit longer
                self.cycle_hold = 12.0
            if self.snd and self.hunt:                     # while hunting, only big alarms
                if big & set(kinds):
                    self.snd.play(alarm)
            elif self.snd:
                if big & set(kinds):
                    self.snd.play(alarm)
                elif "flock" in kinds:
                    self.snd.play("flock")
                elif any(k.startswith("notable") for k in kinds):
                    self.snd.play("notable")
                elif kinds == ["plane"] * len(kinds):
                    self.snd.play("plane")
                else:
                    for f in new[-3:]:                 # at most a few clicks per frame
                        self.snd.play("node" if f[4] else f[1])
        with self.m.lock:
            newer = [m for m in self.m.msgs[-10:] if m.get("t", 0) > self.msgs_seen]
        if newer:
            self.msgs_seen = newer[-1]["t"]
            if self.snd and any(not m.get("me") for m in newer):
                self.snd.play("msg")

    def tick(self):
        """Sounds, Geiger clicks and auto-cycling: runs every 40 ms, separate from drawing."""
        self.pump_sounds()
        w = getattr(self, "wifictl", None)
        if w is not None and w.mode == "auto" and self.b.fails_in_row >= 3 and self.b.state != "connected":
            self.b.fails_in_row = 0
            if w.is_on():
                threading.Thread(target=self._auto_wifi_off, daemon=True).start()
        if time.time() - self.start >= SPLASH_LEN:
            self.cycle_tick()

    def frame_interval(self):
        if self.animating():
            return 0.1
        if self.cfg.get("saver"):
            return 1.0
        return 0.2 if self.rain_on() else 0.5

    # ---- screen power
    def power_init(self):
        self.dark = False
        self.last_input = time.time()
        self._alert_seen = 0.0

    def screen_off_after(self):
        return int(self.cfg.get("screen_off", 0) or 0)

    def power_tick(self):
        """Every second or so: keep the backlight where it should be, and dim after idle."""
        now = time.time()
        newest = max(self.s.alert[1], self.m.alert[1])
        try:
            self.map_tick()
        except Exception:  # noqa: BLE001
            log_err("map tick")
        if self.dark and newest > self._alert_seen:      # a new alert or message: show it
            self.wake()
        self._alert_seen = max(self._alert_seen, newest)
        off = self.screen_off_after()
        if not self.dark and off and now - self.last_input > off and not self.spec_hunt:
            self.dark = True
        set_backlight(0 if self.dark else int(self.cfg.get("brightness", 100)))

    def wake(self):
        self.last_input = time.time()
        if self.dark:
            self.dark = False
            set_backlight(int(self.cfg.get("brightness", 100)))

    def _auto_wifi_off(self):
        if self.wifictl.off_for_biscuit("(auto: Biscuit kept failing)"):
            self.toast = ("Wi-Fi off so the Biscuit can connect", time.time())
        elif self.wifictl.msg:
            self.toast = (self.wifictl.msg, time.time())

    def animating(self):
        """True while something on screen moves, so it needs quick redraws."""
        now = time.time()
        if now - self.start < SPLASH_LEN or self.screen in (7, 9) or self.spec_hunt:
            return True
        if self.cfg.get("cycle_on") and not self.busy_here():
            return True                          # the gold countdown bar
        for _msg, t in (self.toast, self.s.alert, self.m.alert):
            if _msg and now - t < 3.5:
                return True
        return False

    def render(self):
        img = Image.new("RGB", (W, H), BG)
        d = ImageDraw.Draw(img)
        if time.time() - self.start < SPLASH_LEN:
            return self.splash_frame(time.time() - self.start)
        self.top(d)
        if self.view == "home":
            self.draw_home(d)
        elif self.view == "settings":
            self.draw_settings(d)
        elif self.view == "contacts":
            self.draw_contacts(d)
        elif self.view == "nodes":
            self.draw_nodes(d)
        elif self.view == "learn":
            self.draw_learn(d)
        elif self.view == "detail" and self.detail:
            self.draw_detail(d)
        elif self.menu:
            self.draw_menu(d)
        else:
            [self.dash, self.wifi, self.bt, self.pro, self.gpsview, self.chat,
             self.upload, self.radar, self.alerts, self.hunt_view, self.sky, self.radio,
             self.sounds_view, self.map_view][self.screen](d)
            if self.screen == 5 and self.emoji_sel is not None:
                self.emoji_draw(d)
            elif self.screen != 5:
                self.emoji_sel = None               # left the chat: the picker closes
        self.b.fast_poll = self.screen == 3
        self.bottom(d)
        if self.cfg.get("cycle_on") and not self.busy_here():
            per = float(self.cfg.get("cycle_seconds", 8)) + self.cycle_hold
            f = max(0.0, min(1.0, (time.time() - self.cycle_t) / per))
            d.line([0, H - 15, int(W * f), H - 15], fill=ACC)
        for kind, (msg, t) in (("toast", self.toast), ("alert", self.s.alert), ("alert", self.m.alert)):
            if msg and time.time() - t < 3.5:
                police = kind == "alert" and msg == self.s.alert[0] and self.s.alert_cat == "police"
                if kind == "toast" or police or int(time.time() * 3) % 2 == 0:
                    fill = ACC if kind == "toast" else BAD
                    if police and int(time.time() * 4) % 2:
                        fill = BLUE
                    d.rectangle([0, 18, W, 38], fill=fill)
                    self.text(d, (W // 2, 28), msg, self.f12b, ALERT_FG, "mm")
                break
        if self.rain_on():
            img = self.add_rain(img)
        return img

    # ---- code-rain start screen
    def _rain_assets(self):
        if getattr(self, "_rain_key", None) == self.theme:
            return self._rain
        import random
        from PIL import ImageFilter
        cw, chh = 6, 8
        cols, rows = W // cw, H // chh
        col = (255, 52, 36) if self.theme == "night" else (60, 255, 110)
        def tf(name, size):
            for d in ("/usr/share/fonts/truetype/dejavu", "/usr/share/fonts/dejavu"):
                p = os.path.join(d, name)
                if os.path.exists(p):
                    return ImageFont.truetype(p, size)
            return ImageFont.load_default()
        small = tf("DejaVuSansMono-Bold.ttf", 8)
        chars = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ$#@%&*+=<>?:"
        # pre-drawn glyph tiles at 10 brightness levels (9 = the white-hot head)
        tiles = []
        for lv in range(10):
            if lv == 9:
                c = tuple(int(v + (255 - v) * 0.75) for v in col)
            else:
                c = tuple(int(v * (0.12 + 0.88 * lv / 8)) for v in col)
            row = []
            for chh_ in chars:
                tile = Image.new("RGBA", (cw, chh), (0, 0, 0, 0))
                ImageDraw.Draw(tile).text((cw / 2, chh / 2), chh_, font=small, fill=c + (255,), anchor="mm")
                row.append(tile)
            tiles.append(row)
        # which cells belong to the word
        big = tf("DejaVuSans-Bold.ttf", 86)
        mask = Image.new("L", (W, H), 0)
        ImageDraw.Draw(mask).text((W // 2, H // 2 - 2), "Gravy", font=big, fill=255, anchor="mm")
        word = [(c, r) for r in range(rows) for c in range(cols)
                if mask.getpixel((c * cw + cw // 2, r * chh + chh // 2)) > 110]
        glow_a = mask.filter(ImageFilter.GaussianBlur(6)).point(lambda v: min(255, int(v * 0.95)))
        glow = Image.new("RGBA", (W, H), col + (0,))
        glow.putalpha(glow_a)
        rng = random.Random(1729)
        drops = []
        for c in range(cols):
            trail = rng.randint(6, 15)
            drops.append(dict(off=rng.uniform(-rows * 1.5, rows), sp=rng.uniform(11, 24), trail=trail,
                              period=rows + trail + rng.randint(2, 12)))
        lock = {}
        for (c, r) in word:                    # a word cell locks when its column's drop first reaches it
            dp = drops[c]
            tl = (r - dp["off"]) / dp["sp"]
            step = dp["period"] / dp["sp"]
            while tl < 0.7:
                tl += step
            lock[(c, r)] = min(tl, 2.2 + rng.uniform(0, 0.25))
        cell = Image.new("RGBA", (cw, chh), tuple(int(v * 0.32) for v in col) + (255,))
        # the clean, solid word the code settles into
        solid = Image.new("RGBA", (W, H), (0, 0, 0, 0))
        sd = ImageDraw.Draw(solid)
        light = tuple(int(v + (255 - v) * 0.45) for v in col)
        sd.text((W // 2, H // 2 - 2), "Gravy", font=big, fill=light + (255,), anchor="mm",
                stroke_width=2, stroke_fill=col + (255,))
        self._rain = dict(cw=cw, ch=chh, cols=cols, rows=rows, tiles=tiles, n=len(chars), word=word,
                          lock=lock, drops=drops, glow=glow, col=col, cell=cell, solid=solid)
        self._rain_key = self.theme
        return self._rain

    def splash_frame(self, t):
        """Animated start screen: Matrix-style code rain that leaves "Gravy" spelled out in glowing code."""
        A = self._rain_assets()
        cw, chh, rows, tiles, n = A["cw"], A["ch"], A["rows"], A["tiles"], A["n"]
        img = Image.new("RGBA", (W, H), (2, 8, 4, 255) if self.theme != "night" else (8, 2, 2, 255))
        rain = 1.0 if t < 2.3 else max(0.0, 1 - (t - 2.3) / 0.6)        # the rain thins out at the end
        tick = int(t * 12)
        locked = {k for k, tl in A["lock"].items() if tl <= t}
        if rain > 0:
            for c, dp in enumerate(A["drops"]):
                head = (dp["off"] + dp["sp"] * t) % dp["period"]
                for k in range(dp["trail"]):
                    r = int(head) - k
                    if 0 <= r < rows and (c, r) not in locked:          # rain doesn't cover the word
                        lv = 9 if k == 0 else int(8 * (1 - k / dp["trail"]))
                        lv = int(lv * rain) if lv < 9 else (9 if rain > 0.6 else int(8 * rain))
                        if lv <= 0:
                            continue
                        g = (c * 7 + r * 13 + (tick if k < 3 else tick // 3) * (k + 1)) % n
                        tile = tiles[lv][g]
                        img.paste(tile, (c * cw, r * chh), tile)
        # the word: glow underneath, then the locked-in characters
        gf = max(0.0, min(1.0, (t - 1.7) / 0.9))
        if gf > 0:
            gl = A["glow"].copy()
            gl.putalpha(gl.getchannel("A").point(lambda v, f=gf: int(v * f)))
            img = Image.alpha_composite(img, gl)
        for (c, r) in A["word"]:
            tl = A["lock"][(c, r)]
            if t < tl:
                continue
            age = t - tl
            lv = 9 if age < 0.18 else 8
            if age > 0.25:                                         # lit cell behind the glyph
                img.paste(A["cell"], (c * cw, r * chh))
            g = (c * 31 + r * 17) % n if age > 0.4 else (c * 31 + r * 17 + tick) % n
            tile = tiles[lv][g]
            img.paste(tile, (c * cw, r * chh), tile)
        sf = max(0.0, min(1.0, (t - 2.35) / 0.45))      # code settles into the solid word
        if sf > 0:
            dim = Image.new("RGBA", (W, H), (0, 0, 0, int(150 * sf)))
            img = Image.alpha_composite(img, dim)
            gl = A["glow"].copy()
            gl.putalpha(gl.getchannel("A").point(lambda v, f=sf: int(v * f)))
            img = Image.alpha_composite(img, gl)
            so = A["solid"].copy()
            so.putalpha(so.getchannel("A").point(lambda v, f=sf: int(v * f)))
            img = Image.alpha_composite(img, so)
        img = img.convert("RGB")
        if t > SPLASH_LEN - 0.35:
            fo = min(1.0, (t - (SPLASH_LEN - 0.35)) / 0.35)
            img = Image.blend(img, Image.new("RGB", (W, H), BG), fo)
        return img

    def splash(self, d):                      # kept for anything that still calls it
        d._image.paste(self.splash_frame(2.6))

    def top(self, d):
        d.rectangle([0, 0, W, 17], fill=PANEL)
        if THEME["LINE"]:
            d.line([0, 17, W, 17], fill=THEME["LINE"])
        st = self.b.state
        col = GOOD if st == "connected" else WARN if st in ("scanning", "connecting") else \
            DIM if st in ("off", "stopped") else BAD
        d.ellipse([5, 5, 12, 12], fill=col)
        label = {"connected": "Biscuit", "scanning": "Searching", "connecting": "Connecting",
                 "idle": "Offline", "off": "Biscuit off", "stopped": "Not found"}.get(st, st)
        if self.use_local():
            label = "Cardputer"
            col = GOOD if self.local.running else DIM
            d.ellipse([5, 5, 12, 12], fill=col)
        self.text(d, (16, 3), label, self.b10b)
        x = 16 + d.textlength(label, font=self.b10b) + 6
        bat = self.b.status_json.get("battery")
        if st == "connected" and isinstance(bat, int) and bat >= 0:
            self.text(d, (x, 3), "%d%%" % bat, self.b10, GOOD if bat > 30 else WARN if bat > 15 else BAD)
            x += 30
        # right side (right to left): clock, Cardputer battery, GPS, LoRa
        clock = datetime.now().strftime("%H:%M")
        self.text(d, (W - 4, 3), clock, self.b10, ACC if self.cfg.get("cycle_on") else DIM, "ra")
        rx = W - 4 - d.textlength(clock, font=self.b10) - 6
        rx = self.draw_battery(d, rx)
        fx = self.g.snapshot()
        if self.g.state == "connected":
            gtxt, gc = ("GPS %d" % fx.sats, GOOD) if fx.valid else ("GPS --", WARN)
        else:
            gtxt, gc = ("GPS off" if self.g.state == "off" else "GPS ?"), BAD
        if fx.valid and fx.src:
            gtxt, gc = "GPS LoRa", GOOD
        self.text(d, (rx, 3), gtxt, self.b10, gc, "ra")
        rx -= d.textlength(gtxt, font=self.b10) + 6
        if self.m.state != "off":
            lc = GOOD if self.m.state == "connected" else DIM
            lt = ("MC" if self.m.net == "meshcore" else "MT") + (" %d" % self.m.unread if self.m.unread else "")
            self.text(d, (rx, 3), lt, self.b10, ACC if self.m.unread else lc, "ra")
            rx -= d.textlength(lt, font=self.b10) + 6
        if self.b.running_cmd and rx - x > 20:          # scan mode fills whatever room is left
            dot = "●" if int(time.time() * 2) % 2 else "○"
            self.text(d, (x, 3), self.fit(d, dot + " " + MODES[self.mode][0], self.b10, rx - x - 4),
                      self.b10, ACC)

    def draw_battery(self, d, rx):
        """Battery icon + percent, right-aligned at rx. Returns the new right edge for the next item.
        Read at most every 20 s (it changes slowly)."""
        now = time.time()
        if now - getattr(self, "_bat_t", 0) > 20:
            self._bat_t = now
            self._bat = battery_state()
        pct, charging = getattr(self, "_bat", (None, False))
        if pct is None:
            return rx
        col = GOOD if pct > 30 or charging else WARN if pct > 15 else BAD
        if pct <= 10 and not charging and int(now * 2) % 2:
            col = OFF                                   # blink when nearly empty
        txt = "%d%%" % pct
        self.text(d, (rx, 3), txt, self.b10, col, "ra")
        rx -= d.textlength(txt, font=self.b10) + 3
        bw, bh, top = 15, 8, 5                          # body, then the little nub on the right
        x0 = rx - bw - 2
        d.rectangle([x0, top, x0 + bw, top + bh], outline=col)
        d.rectangle([x0 + bw + 1, top + 2, x0 + bw + 2, top + bh - 2], fill=col)
        fill_w = int((bw - 3) * pct / 100)
        if fill_w > 0:
            d.rectangle([x0 + 2, top + 2, x0 + 1 + fill_w, top + bh - 2], fill=col)
        if charging:                                    # a lightning bolt over the icon
            cx = x0 + bw // 2
            bolt = [(cx + 2, top - 2), (cx - 3, top + 5), (cx, top + 5), (cx - 2, top + bh + 2),
                    (cx + 4, top + 3), (cx + 1, top + 3), (cx + 3, top - 2)]
            d.polygon(bolt, fill=PANEL)
            d.polygon([(px, py) for px, py in bolt], outline=PANEL, fill=WARN)
        return x0 - 6

    def bottom(self, d):
        d.rectangle([0, H - 14, W, H], fill=PANEL)
        if THEME["LINE"]:
            d.line([0, H - 15, W, H - 15], fill=THEME["LINE"])
        nh = self.nav_hint()
        if nh:
            hint = nh
        elif self.menu:
            hint = "; . pick  ENTER ok  M back"
        elif self.screen == 5:
            hint = "ENTER send  TAB net  ESC back"
        elif self.screen == 6 and self.keyedit is not None:
            hint = "TAB next  ENTER save  ESC"
        elif self.screen == 6:
            hint = "U all  W WiGLE  D WDG  K keys"
        elif self.screen == 7:
            hint = "SPC %s  S sound %s" % ("stop" if self.b.running_cmd else "scan",
                                         "on" if self.cfg.get("sound", True) else "off")
        elif self.screen in (1, 2, 8):
            hint = "; . pick  F hunt  I mine"
        elif self.screen == 9:
            hint = "F stop hunt  S sound  M mode"
        elif self.screen == 4:
            hint = "Z add privacy zone  X remove"
        elif self.screen == 10:
            hint = "; . scroll  U on screen 7 uploads"
        elif self.screen == 12:
            hint = "ENTER voice  , / vol  SPC test"
        elif self.screen == 11:
            hint = {0: "TAB page ; . pick ENTER job",
                    1: "TAB page  L listen  C rescan",
                    2: "TAB page  ; . scroll",
                    3: "TAB page  ; . scroll",
                    4: "TAB page  ; . scroll",
                    5: "ENTER tune L mute -/= squelch",
                    6: "TAB ; . band  F hunt peak"}[self.rpage]
            if self.fix_serials:
                hint = "Y write serials   N cancel"
        elif self.screen == 3 and self.ota_form and self.ota_form.get("confirm"):
            hint = "Y update now   N cancel"
        elif self.screen == 3 and self.ota_form:
            hint = "TAB next  ENTER ok  ESC cancel"
        elif self.screen == 3 and self.b.ota_active:
            hint = "C cancel update"
        elif self.screen == 3:
            hint = "U update fw  V %s  R refresh" % ("health" if self.health_nodes else "nodes")
        else:
            hint = "SPC %s  [ ] screen  C %s" % ("stop" if self.b.running_cmd else "start",
                                             "stay" if self.cfg.get("cycle_on") else "cycle")
        self.text(d, (4, H - 12), hint, self.b9, DIM)
        x = W - 4
        for i in range(len(self.SCREENS) - 1, -1, -1):
            lab = self.TABS[i]
            on = i == self.screen and not self.menu and self.view is None
            wdt = d.textlength(lab, font=self.b9) + 3
            if on:
                d.rectangle([x - wdt - 1, H - 13, x + 1, H - 1], fill=ACC)
            self.text(d, (x - wdt / 2, H - 7), lab, self.b9, BG if on else DIM, "mm")
            x -= wdt + 1

    def stat(self, d, x, y, w, label, val, c):
        d.rounded_rectangle([x, y, x + w, y + 44], 5, fill=PANEL,
                            outline=THEME["LINE"] if THEME["LINE"] else None)
        self.text(d, (x + w // 2, y + 20), str(val), self.f20b, c, "mm")
        self.text(d, (x + w // 2, y + 37), label, self.f9, DIM, "mm")

    def dash(self, d):
        with self.s.lock:
            nw, nb, nf = len(self.s.wifi), len(self.s.bt), len(self.s.flock)
            nn = sum(1 for n in self.s.nodes.values() if time.time() - n.last < 60)
            ev = list(self.s.events[-3:])
            rows = self.s.log.rows
            skipped = self.s.no_fix_skipped
            logname = os.path.basename(self.s.log.path) if self.s.log.f else ""
        bw = 75
        self.stat(d, 4, 22, bw, "WiFi", nw, BLUE)
        self.stat(d, 83, 22, bw, "Bluetooth", nb, GOOD)
        self.stat(d, 162, 22, bw, "Flock", nf, BAD if nf else DIM)
        self.stat(d, 241, 22, bw, "Nodes live", nn, NODEC if nn else DIM)
        y = 72
        m = MODES[self.mode]
        self.text(d, (6, y), "Mode:", self.f10, DIM)
        mx = 8 + d.textlength("Mode:", font=self.f10)
        self.text(d, (mx, y), m[0], self.f10b, ACC)
        self.text(d, (mx + d.textlength(m[0], font=self.f10b) + 6, y),
                  self.fit(d, m[2], self.f9, 300 - mx - d.textlength(m[0], font=self.f10b)), self.f9, DIM)
        y += 14
        if logname:
            self.text(d, (6, y), self.fit(d, "Log: %s  (%d rows)" % (logname, rows), self.f9, 308), self.f9)
        else:
            self.text(d, (6, y), "Not logging. SPACE starts the selected mode.", self.f9, DIM)
        y += 12
        zone = self.s.zone_at(self.g.snapshot())
        if zone:
            self.text(d, (6, y), "Privacy zone: %s - nothing is being logged" % zone, self.f9, NODEC)
            y += 12
        if self.b.running_cmd and self.g.state == "connected" and not self.g.snapshot().valid:
            self.text(d, (6, y), "No GPS fix - results shown but not logged (%d)" % skipped, self.f9, WARN)
            y += 12
        with self.s.lock:
            nn_cats = {}
            for n in self.s.notable.values():
                nn_cats[n["sig"]["cat"]] = nn_cats.get(n["sig"]["cat"], 0) + 1
        if nn_cats:
            x = 6
            self.text(d, (x, y), "Notable:", self.f9, DIM)
            x += d.textlength("Notable: ", font=self.f9)
            for cat, n in sorted(nn_cats.items(), key=lambda kv: kv[0] != "police"):
                t = "%s %d  " % ({"police": "Police", "glasses": "Glasses", "skimmer": "Skimmer",
                                  "tracker": "Tracker", "drone": "Drone", "camera": "Camera",
                                  "tool": "Tool", "storm": "Weather", "weather": "Weather",
                                  "follow": "Follow?"}.get(cat, cat), n)
                self.text(d, (x, y), t, self.f9, self.cat_col(cat))
                x += d.textlength(t, font=self.f9)
            y += 12
        if self.b.last_msg:
            self.text(d, (6, y), self.fit(d, "Biscuit: " + self.b.last_msg, self.f9, 308), self.f9, DIM)
            y += 12
        for t, e in ev[::-1]:
            if y > H - 28:
                break
            self.text(d, (6, y), self.fit(d, "%s  %s" % (datetime.fromtimestamp(t).strftime("%H:%M:%S"), e),
                                          self.f9, 308), self.f9, WARN)
            y += 11

    def _list(self, d, items, rowfn, empty):
        y0, rh = 21, self.R(13)
        rows = (H - 14 - y0) // rh
        self.list_items = items
        if not items:
            self.text(d, (W // 2, 90), empty, self.f10, DIM, "mm")
            return
        self.sel = max(0, min(self.sel, len(items) - 1))
        if self.sel < self.scroll:
            self.scroll = self.sel
        elif self.sel >= self.scroll + rows:
            self.scroll = self.sel - rows + 1
        self.scroll = max(0, min(self.scroll, max(0, len(items) - rows)))
        for i, it in enumerate(items[self.scroll:self.scroll + rows]):
            y = y0 + i * rh
            if self.scroll + i == self.sel and self.screen in (1, 2, 8):
                d.rectangle([0, y - 1, W, y + rh - 2], fill=SEL)
            elif i % 2 == 0:
                d.rectangle([0, y - 1, W, y + rh - 2], fill=STRIPE)
            rowfn(d, y, it)
        if len(items) > rows:
            frac = self.scroll / max(1, len(items) - rows)
            top = y0 + int(frac * (rows * rh - 14))
            d.rectangle([W - 3, top, W - 1, top + 14], fill=DIM)

    def _ago_col(self, s):
        return TXT if time.time() - s.last < 15 else DIM

    def wifi(self, d):
        with self.s.lock:
            items = sorted(self.s.wifi.values(), key=lambda s: (time.time() - s.last > 15, -s.rssi))

        def row(d, y, s):
            c = self._ago_col(s)
            self.bars(d, 4, y, s.rssi, BLUE)
            label = s.name or "<hidden>"
            if s.tag:
                nb = self.s.notable.get(s.mac)
                c = self.cat_col(nb["sig"]["cat"]) if nb else WARN
                label = s.tag + " · " + (s.name or "hidden")
            mark = "mine" if s.mac in self.cfg.get("ignore", []) else "N" if s.node else ""
            room = self.rcols(d, y, [
                (mark, self.f9, NODEC if mark == "N" else DIM, 3),
                ("%-6s" % SEC_SHORT.get(s.sec, s.sec.strip("[]")[:6]), self.f9,
                 BAD if s.sec == "[OPEN]" else DIM, 1),
                ("ch%d" % s.ch, self.f9, DIM, 2),
                ("%4d" % s.rssi, self.f9, c, 0)])
            self.text(d, (20, y), self.fit(d, label, self.f10, room), self.f10,
                      c if s.name or s.tag else DIM)
        self._list(d, items, row, "No WiFi yet - press SPACE to start")

    def bt(self, d):
        with self.s.lock:
            items = sorted(self.s.bt.values(), key=lambda s: (time.time() - s.last > 15, -s.rssi))
            flock = set(self.s.flock)

        def row(d, y, s):
            c = BAD if s.mac in flock else self._ago_col(s)
            self.bars(d, 4, y, s.rssi, GOOD)
            label = s.name or s.mac
            if s.tag:
                nb = self.s.notable.get(s.mac)
                c = self.cat_col(nb["sig"]["cat"]) if nb else WARN
                label = s.tag + (" · " + s.name if s.name and not s.name.startswith(s.tag.split()[0]) else "")
            mark = "mine" if s.mac in self.cfg.get("ignore", []) else "N" if s.node else ""
            room = self.rcols(d, y, [
                (mark, self.f9, NODEC if mark == "N" else DIM, 3),
                ((s.type or "")[:5], self.f9, DIM, 2),
                (s.mac[-8:], self.f9, DIM, 1),
                ("%4d" % s.rssi, self.f9, c, 0)])
            self.text(d, (20, y), self.fit(d, label, self.f10, room), self.f10,
                      c if s.name or s.tag else DIM)
        self._list(d, items, row, "No Bluetooth devices yet")

    @staticmethod
    def current_wifi():
        import subprocess
        for cmd in (["iwgetid", "-r"], ["nmcli", "-t", "-f", "active,ssid", "dev", "wifi"]):
            try:
                out = subprocess.run(cmd, capture_output=True, text=True, timeout=3).stdout
            except Exception:  # noqa: BLE001
                continue
            if cmd[0] == "iwgetid" and out.strip():
                return out.strip()
            for ln in out.splitlines():
                if ln.startswith("yes:"):
                    return ln[4:]
        return ""

    def pro(self, d):
        if self.ota_form:
            return self.ota_view(d)
        if self.health_nodes:
            return self.nodes(d)
        b = self.b
        sj = b.status_json or {}
        if b.state == "off":
            self.text(d, (W // 2, 70), "Biscuit search is off", self.f12b, DIM, "mm")
            self.text(d, (W // 2, 90), "Settings > Look for Biscuit turns it back on", self.f9, DIM, "mm")
            return
        if b.state == "stopped":
            self.text(d, (W // 2, 70), "No Biscuit found", self.f12b, DIM, "mm")
            self.text(d, (W // 2, 90), "Stopped looking. Settings > Look for Biscuit looks again", self.f9, DIM, "mm")
            return
        if b.state != "connected":
            self.text(d, (W // 2, 70), "Biscuit not connected", self.f12b, WARN, "mm")
            self.text(d, (W // 2, 90), self.fit(d, b.last_msg or "Searching...", self.f9, 300),
                      self.f9, DIM, "mm")
            return
        title = (b.model or "Biscuit") + ("   #" + b.serial if b.serial else "")
        self.text(d, (6, 20), self.fit(d, title, self.f10b, 220), self.f10b, ACC)
        age = time.time() - b.status_t if b.status_t else 999
        self.text(d, (W - 6, 21), "updated %ds ago" % age if age < 999 else "no status yet", self.f9,
                  DIM if age < 20 else WARN, "ra")
        # battery
        bat = sj.get("battery")
        y = 36
        self.text(d, (6, y), "Battery", self.f9, DIM)
        bx = 52
        d.rectangle([bx, y, bx + 70, y + 10], outline=DIM)
        d.rectangle([bx + 70, y + 3, bx + 72, y + 7], fill=DIM)
        if isinstance(bat, int) and bat >= 0:
            c = GOOD if bat > 30 else WARN if bat > 15 else BAD
            d.rectangle([bx + 2, y + 2, bx + 2 + 66 * bat / 100, y + 8], fill=c)
            self.text(d, (bx + 78, y - 1), "%d%%" % bat, self.f10b, c)
        else:
            self.text(d, (bx + 78, y - 1), "n/a", self.f10, DIM)
        # temperature
        t = sj.get("temperatureC")
        y += 15
        self.text(d, (6, y), "Temp", self.f9, DIM)
        if isinstance(t, (int, float)):
            c = BAD if t >= 80 else WARN if t >= 65 else GOOD
            self.text(d, (52, y - 1), "%.0f °C  (%.0f °F)" % (t, t * 9 / 5 + 32), self.f10b, c)
        else:
            self.text(d, (52, y - 1), "n/a", self.f10, DIM)
        # scanner link
        y += 15
        self.text(d, (6, y), "Scanner", self.f9, DIM)
        if "c5Connected" in sj:
            ok = bool(sj.get("c5Connected"))
            st = STATUS_NAMES.get(sj.get("c5State"), "?")
            self.text(d, (52, y - 1), ("linked - %s" % st) if ok else "NOT LINKED", self.f10,
                      GOOD if ok else BAD)
        else:
            self.text(d, (52, y - 1), STATUS_NAMES.get(sj.get("status"), "?"), self.f10)
        # right column: firmware + CPU + memory
        x2 = 170
        rows = [("Main fw", b.fw or "?"), ("Scanner fw", b.sw or ("-" if b.fw else "?")),
                ("Slots", "%s / %s" % (sj.get("wroomPartition", "?"), sj.get("c5Partition", "?")))]
        mhz = [v for v in (sj.get("wroomCpuMhz"), sj.get("c5CpuMhz")) if isinstance(v, int)]
        if mhz:
            rows.append(("CPU", " / ".join("%d" % m for m in mhz) + " MHz"))
        heap = [h for h in (sj.get("wroomHeap"), sj.get("c5Heap")) if isinstance(h, list) and h]
        if heap:
            rows.append(("Free mem", " / ".join("%dK" % (h[0] // 1024) for h in heap)))
        for i, (k, v) in enumerate(rows):
            yy = 36 + i * 13
            self.text(d, (x2, yy), k, self.f9, DIM)
            self.text(d, (x2 + 54, yy - 1), self.fit(d, str(v), self.f10, W - x2 - 58), self.f10)
        # nodes summary
        y = 104
        with self.s.lock:
            nodes = list(self.s.nodes.values())
        live = sum(1 for n in nodes if time.time() - n.last < 60)
        self.text(d, (6, y), "Nodes: %d live, %d seen this session  (V for the list)" % (live, len(nodes)),
                  self.f9, NODEC if live else DIM)
        # firmware update status
        y += 13
        last = sj.get("lastOtaResult")
        if b.ota_active or b.ota_stages:
            d.rectangle([4, y, W - 4, H - 16], fill=PANEL)
            hdr = "Updating firmware..." if b.ota_active else "Last update: %s" % (last or "?")
            self.text(d, (8, y + 1), hdr, self.f10b, WARN if b.ota_active else
                      GOOD if last == "success" else BAD if last in ("error", "cancelled") else TXT)
            for i, (_, stg) in enumerate(b.ota_stages[-2:]):
                self.text(d, (8, y + 14 + i * 11), self.fit(d, stg, self.f9, W - 20), self.f9, DIM)
        elif last:
            self.text(d, (6, y), "Last firmware update: %s" % last, self.f9,
                      GOOD if last == "success" else WARN)

    def ota_view(self, d):
        f = self.ota_form
        if f.get("confirm"):
            self.text(d, (W // 2, 44), "Update the Biscuit's firmware?", self.f12b, ACC, "mm")
            lines = ["It joins \"%s\" and downloads the latest" % f["ssid"],
                     "%s release, installs it and restarts." % ("BETA" if f["channel"] == "beta" else "stable"),
                     "Any scan stops. Keep it powered and in Wi-Fi range.",
                     "It takes a few minutes. Progress shows on this screen."]
            for i, t in enumerate(lines):
                self.text(d, (W // 2, 66 + i * 13), self.fit(d, t, self.f9, 304), self.f9, TXT, "mm")
            self.text(d, (W // 2, 132), "Y = update now     N = cancel", self.f10b, WARN, "mm")
            return
        self.text(d, (6, 21), "Firmware update - Wi-Fi the Biscuit should use", self.f10b, ACC)
        for i, (k, label) in enumerate((("ssid", "Wi-Fi name"), ("pw", "Wi-Fi password"))):
            y = 38 + i * 34
            on = f["field"] == i
            self.text(d, (6, y), label, self.f9, ACC if on else DIM)
            d.rectangle([4, y + 12, W - 4, y + 28], fill=SEL if on else PANEL)
            v = f[k]
            shown = v if k == "ssid" else "•" * len(v)
            if on:
                shown += "_" if int(time.time() * 2) % 2 else " "
            while shown and d.textlength(shown, font=self.f10) > W - 16:
                shown = shown[1:]
            self.text(d, (8, y + 14), shown, self.f10)
        on = f["field"] == 2
        d.rectangle([4, 106, 200, 120], fill=SEL if on else PANEL)
        self.text(d, (8, 107), "Channel: %s %s" % ("BETA" if f["channel"] == "beta" else "stable",
                                                   "  (SPACE switches)" if on else ""),
                  self.f10, WARN if f["channel"] == "beta" else TXT)
        self.text(d, (6, 126), "The Biscuit downloads the update itself over this Wi-Fi.",
                  self.f9, DIM)
        self.text(d, (6, 138), "Your password is used once and not saved.", self.f9, DIM)

    def nodes(self, d):
        with self.s.lock:
            items = sorted(self.s.nodes.values(), key=lambda n: n.mac)
        if not items:
            lines = [("No node data yet.", TXT),
                     ("Nodes pair to the Biscuit Pro, not to the Cardputer:", DIM),
                     ("1. In Biscuit Manager: Settings > Node Management", DIM),
                     ("2. Role = Manager, then Nearby > Start > Add to Memory", DIM),
                     ("3. Close the phone app; Saved nodes reconnect on", DIM),
                     ("   their own. Start a wardrive here to see them.", DIM)]
            for i, (t, c) in enumerate(lines):
                self.text(d, (8, 26 + i * 14), self.fit(d, t, self.f9, 306),
                          self.f10 if i == 0 else self.f9, c)
            self._settings_hint(d, 112)
            return

        def row(d, y, n):
            live = time.time() - n.last < 60
            d.ellipse([5, y + 2, 11, y + 8], fill=GOOD if live else OFF)
            self.text(d, (16, y), n.mac, self.f10, TXT if live else DIM)
            self.text(d, (140, y), "WiFi %d" % n.wifi, self.f9, BLUE)
            self.text(d, (200, y), "BT %d" % n.bt, self.f9, GOOD)
            ago = int(time.time() - n.last)
            self.text(d, (W - 6, y), "%ds" % ago if ago < 120 else "%dm" % (ago // 60), self.f9, DIM, "ra")
        self._list(d, items, row, "")

    def _settings_hint(self, d, y):
        sj = self.b.settings_json
        if not sj:
            return
        keys = [k for k in sj if any(w in k.lower() for w in ("node", "manager", "fleet", "role", "mesh"))]
        if keys:
            txt = "Biscuit: " + ", ".join("%s=%s" % (k, sj[k]) for k in keys[:4])
            self.text(d, (8, y + 4), self.fit(d, txt, self.f9, 304), self.f9, NODEC)

    def gpsview(self, d):
        fx = self.g.snapshot()
        src = self.g.port or "-"
        kind = "Cap GNSS" if src in GPS.CAP_PORTS else "USB GPS" if src != "-" else "none"
        if fx.src:
            kind, src = "LoRa board", fx.src
        rows = [("Source", "%s  %s" % (kind, src)),
                ("State", self.g.state + ("  %d baud" % self.g.baud if self.g.baud else "")),
                ("Fix", "YES" if fx.valid else "no"),
                ("Satellites", str(fx.sats)),
                ("Latitude", "%.6f" % fx.lat if fx.valid else "-"),
                ("Longitude", "%.6f" % fx.lon if fx.valid else "-"),
                ("Altitude", "%.0f m" % fx.alt if fx.valid else "-"),
                ("HDOP / speed", "%.1f / %.0f km/h" % (fx.hdop, fx.speed_kmh)),
                ("Privacy zone", (self.s.zone_at(fx) + " - not logging") if self.s.zone_at(fx) else
                 "%d set, not inside one" % len(self.cfg.get("privacy_zones", [])))]
        vx = 8 + max(d.textlength(k, font=self.f10) for k, _v in rows) + 10
        rh = self.R(13) if self.R(13) * len(rows) <= H - 36 else (H - 36) // len(rows)
        for i, (k, v) in enumerate(rows):
            y = 22 + i * rh
            self.text(d, (8, y), k, self.f10, DIM)
            self.text(d, (vx, y), self.fit(d, v, self.f10, W - vx - 4), self.f10b if k == "Fix" else self.f10,
                      (GOOD if fx.valid else WARN) if k == "Fix" else TXT)

    def chat(self, d):
        m = self.m
        self.m.unread = 0
        # header line
        net = NETS[m.net]
        via = m.via() if hasattr(m, "via") else ""
        peer = self.dm_peer
        if peer and hasattr(m, "mark_read"):
            m.mark_read(peer["key"])
        if peer:
            head = "DM with %s (%s)" % (peer["name"], net)
            hc = NODEC if m.state == "connected" else WARN
            if m.state != "connected":
                head += ": " + m.state
        elif m.state == "connected":
            head = "%s: %s  as %s  %d heard" % (net, m.chan_name, m.my_name, m.node_count())
            dmn = m.dm_unread() if hasattr(m, "dm_unread") else 0
            if dmn:
                head += "  · ✉%d" % dmn
            if via:
                head += "  · " + via
            hc = GOOD
        elif m.state == "off":
            head, hc = "LoRa is turned off in config.json", DIM
        else:
            head, hc = "%s: %s" % (net, m.state), WARN
        d.rectangle([0, 18, W, 30], fill=STRIPE)
        other = "meshtastic" if m.net == "meshcore" else "meshcore"
        ready = hasattr(m, "link_for") and m.link_for(other) is not None
        tab = "TAB: " + NETS[other] + (" ✓" if ready else "")
        tw = d.textlength(tab, font=self.f9)
        self.text(d, (4, 19), self.fit(d, head, self.f9, W - tw - 16), self.f9, hc)
        self.text(d, (W - 4, 19), tab, self.f9, GOOD if ready else DIM, "ra")
        # compose box
        cy = H - 30
        d.rectangle([0, cy, W, H - 15], fill=PANEL)
        caret = "_" if int(time.time() * 2) % 2 else " "
        shown = self.compose
        while shown and self.tlen(d, "> " + shown + "_", self.f10) > W - 40:
            shown = shown[1:]
        self.text(d, (4, cy + 2), "> " + shown + caret, self.f10, ACC)
        if not self.compose and self.is_terminus_peer():
            self.text(d, (24, cy + 3), self.fit(d, self.TERMINUS_HINT, self.f9, W - 60), self.f9, DIM)
        self.text(d, (W - 4, cy + 3), "%d" % (self.maxlen() - self.used()), self.f9, DIM, "ra")
        # messages, newest at the bottom
        msgs = m.visible(peer["key"] if peer else None)
        if not msgs and peer:
            tips = ["No messages with %s yet." % peer["name"], "",
                    "Type and press ENTER. Only %s will see it." % peer["name"]]
            if m.net == "meshcore":
                tips += ["", "MeshCore: you both need each other in contacts.",
                         "If it fails, ask them to send an advert."]
            for i, t in enumerate(tips):
                self.text(d, (W // 2, 46 + i * self.R(13)), self.fit(d, t, self.f9, 300),
                          self.f10 if i == 0 else self.f9, TXT if i == 0 else DIM, "ma")
            return
        if not msgs:
            tips = ["No %s messages yet." % net]
            if m.net == "meshcore" and m.state == "connected":
                tips += ["", "Public channel. Squatch Mesh and other MeshCore",
                         "radios on the US preset will see you.", "Send /advert to announce yourself."]
            if m.state == "no radio on this network":
                tips += ["", "No radio is on %s right now." % net,
                         "Plug in a USB LoRa board running %s," % net,
                         "or press TAB to go back to the other network."]
            if m.state in ("unknown firmware", "checking firmware"):
                tips += ["", "Gravy is asking the USB board what it runs."
                         if m.state == "checking firmware" else
                         "The USB board didn't answer as Meshtastic or MeshCore.",
                         "Settings > LoRa radios shows each board."]
            if m.state in ("not installed", "no radio service"):
                tips += ["", "LoRa needs its radio service running.",
                         "Run:  sudo sh install-lora.sh", "(antenna on the cap first!)"]
                if m.err:
                    tips += ["", m.err]
            for i, t in enumerate(tips):
                self.text(d, (W // 2, 46 + i * 13), self.fit(d, t, self.f9, 300),
                          self.f10 if i == 0 else self.f9, TXT if i == 0 else DIM, "ma")
            return
        rows = []      # (prefix parts or None, text)
        for msg in msgs:
            stamp = datetime.fromtimestamp(msg["t"]).strftime("%H:%M")
            who = ("me" if msg.get("me") else msg.get("who", "?")) + \
                (" (DM)" if msg.get("dm") and not peer else "")
            col = ACC if msg.get("me") else NODEC if msg.get("dm") else BLUE
            mark = ""
            if msg.get("me"):
                mark = " ✓" if msg.get("ok") else " ✗" if msg.get("ok") is False else " …"
            label = who + ":" + mark
            pw = 10 + d.textlength(stamp, font=self.f9) + d.textlength(label, font=self.f9)
            wrapped = self.wrap(d, msg.get("text", ""), self.f10, W - 16, first=W - pw - 6)
            for i, ln in enumerate(wrapped):
                rows.append(((stamp, label, col) if i == 0 else None, ln))
        rh = self.R(12)
        avail = (cy - 33) // rh
        self.chat_scroll = max(0, min(self.chat_scroll, max(0, len(rows) - avail)))
        end = len(rows) - self.chat_scroll
        view = rows[max(0, end - avail):end]
        y = cy - 1 - len(view) * rh
        for pre, ln in view:
            x = 12
            if pre:
                stamp, label, col = pre
                self.text(d, (4, y + 1), stamp, self.f9, DIM)
                wx = 7 + d.textlength(stamp, font=self.f9)
                self.text(d, (wx, y + 1), label, self.f9, col)
                x = wx + d.textlength(label, font=self.f9) + 4
            self.text(d, (x, y), ln, self.f10)
            y += rh

    @staticmethod
    def cat_col(cat):
        return {"police": BAD, "flock": BAD, "skimmer": BAD, "follow": BAD, "storm": BAD, "weather": WARN, "tracker": WARN, "glasses": NODEC,
                "camera": NODEC, "drone": ACC, "tool": BLUE}.get(cat, WARN)

    def alerts(self, d):
        with self.s.lock:
            items = sorted(self.s.notable.values(), key=lambda n: -n["last"])
            flock = [(r, t) for r, t in self.s.flock.values()]
        rows = [dict(cat="flock", label="Flock camera (%s)" % r["method"], name=r["name"], rssi=r["rssi"],
                     last=t, conf="high" if r["method"] in FLOCK_STRONG else "low", node="",
                     mac=r["mac"], kind="bt" if r.get("radio") == "BLE" else "wifi")
                for r, t in flock]
        rows += [dict(cat=n["sig"]["cat"], label=n["sig"]["label"], name=n["name"], rssi=n["rssi"],
                      last=n["last"], conf=n["sig"].get("conf", "low"), node=n["node"],
                      mac=n.get("mac", ""), kind=n.get("kind", "bt")) for n in items]
        rows.sort(key=lambda r: -r["last"])
        if not rows:
            lines = ["Nothing notable yet.", "",
                     "Gravy flags Axon body cams & Tasers, Flock cameras,",
                     "trackers (AirTag, Tile, SmartTag, Chipolo), Meta glasses,",
                     "skimmers, drones, Flipper Zeros, Pwnagotchis, WiFi",
                     "Pineapples (incl. Pager) and Ring setups.",
                     "Add your own: ~/.config/gravy/signatures.json"]
            for i, t in enumerate(lines):
                self.text(d, (8, 26 + i * 13), t, self.f10 if i == 0 else self.f9, TXT if i == 0 else DIM)
            return

        def row(d, y, r):
            c = self.cat_col(r["cat"])
            live = time.time() - r["last"] < 30
            d.ellipse([4, y + 2, 10, y + 8], fill=c if live else OFF)
            lab = r["label"] + ("" if r["conf"] == "high" else "?")
            self.text(d, (14, y), self.fit(d, lab, self.f10b, 140), self.f10b, c)
            self.text(d, (158, y), self.fit(d, r["name"] or "-", self.f9, 70), self.f9, DIM)
            self.text(d, (232, y), "  ✈" if r.get("kind") == "adsb" else "%4d" % r["rssi"], self.f9,
                      TXT if live else DIM)
            ago = int(time.time() - r["last"])
            self.text(d, (W - 14 if r["node"] else W - 6, y),
                      "%ds" % ago if ago < 120 else "%dm" % (ago // 60), self.f9, DIM, "ra")
            if r["node"]:
                self.text(d, (W - 6, y), "N", self.f9, NODEC, "ra")
        self._list(d, rows, row, "")

    def sky(self, d):
        a = self.adsb
        if a is None or a.state in ("off", "no receiver"):
            lines = ["ADS-B: no receiver", "",
                     "Plug an RTL-SDR dongle (1090 MHz antenna) into the Cardputer's USB-A port and "
                     "run once:  sudo sh install-adsb.sh", "",
                     "Planes then show here, get logged for WDGWars and upload with your other logs."]
            if a is not None and a.state == "off":
                lines[0] = "ADS-B is turned off in config.json"
            self.paras(d, 10, 22, lines)
            return
        now = time.time()
        with a.lock:
            planes = [dict(p) for p in a.planes.values() if now - p["last"] < 60]
        withpos = sum(1 for p in a.planes.values() if p["lat"] is not None)
        src = " + ".join(getattr(a, "sources", []) or ["?"])
        hc = GOOD if a.state == "receiving" else WARN
        self.text(d, (6, 19), "✈ %d now · %d this session · %d logged" % (len(planes), a.total, withpos),
                  self.f9, hc)
        self.text(d, (W - 6, 19), src, self.f9, DIM, "ra")
        planes.sort(key=lambda p: (p["dist_km"] is None, p["dist_km"] or 0, -(p["alt_ft"] or 0)))
        y0, rh = 32, self.R(12)
        rows = (H - 14 - y0) // rh
        if not planes:
            self.text(d, (W // 2, 90), "Listening... no aircraft in range yet", self.f10, DIM, "mm")
            return
        self.sel = max(0, min(self.sel, max(0, len(planes) - rows)))
        arrows = "↑↗→↘↓↙←↖"
        for i, p in enumerate(planes[self.sel:self.sel + rows]):
            y = y0 + i * rh
            if i == 0:
                d.rectangle([0, y - 1, W, y + rh - 2], fill=SEL)
            elif i % 2 == 0:
                d.rectangle([0, y - 1, W, y + rh - 2], fill=STRIPE)
            emerg = p["squawk"] in EMERGENCY_SQUAWKS
            heli = p["category"] == "A7"
            name = p["callsign"] or p["icao"]
            alt = "GND" if p["alt_ft"] == 0 else ("%d ft" % p["alt_ft"] if p["alt_ft"] is not None else "-")
            sq = p["squawk"]
            kind = ("HELI", WARN) if heli else ("UAT", NODEC) if p.get("src") == "UAT" else \
                (p["category"] or "", OFF)
            dist = ("%.1f mi" % (p["dist_km"] * 0.621371), BLUE) if p["dist_km"] is not None else \
                ("no pos", OFF) if p["lat"] is None else ("", DIM)
            room = self.rcols(d, y, [
                (kind[0], self.f9, kind[1], 4),
                (("sq " + sq) if sq else "", self.f9, BAD if emerg else DIM, 0 if emerg else 3),
                (dist[0], self.f9, dist[1], 1),
                (arrows[int(((p["heading"] + 22.5) % 360) // 45)] if p["heading"] is not None else "",
                 self.f9, DIM, 5),
                ("%d kt" % p["speed_kt"] if p["speed_kt"] is not None else "", self.f9, DIM, 2),
                (alt, self.f9, TXT, 0)], left=4, min_label=60)
            self.text(d, (4, y), self.fit(d, name, self.f10b, room),
                      self.f10b, BAD if emerg else WARN if heli else TXT)

    def sound_key(self, name):
        rows = 1 + len(SOUND_CATS)
        self.sel = max(0, min(self.sel, rows - 1))
        cat = SOUND_CATS[self.sel - 1][0] if self.sel else None
        if name in ("up", ";"):
            self.sel = (self.sel - 1) % rows
        elif name in ("down", "."):
            self.sel = (self.sel + 1) % rows
        elif name in (",", "left", "/", "right"):
            step = -10 if name in (",", "left") else 10
            if cat is None:
                self.cfg["master_volume"] = max(0, min(100, int(self.cfg.get("master_volume", 70)) + step))
                save_config(self.cfg)
                self.snd.play("wifi", force=True)
            else:
                st = self.snd.setting(cat)
                self.snd.set(cat, vol=max(0, min(100, st["vol"] + step)))
                self.snd.play(cat, force=True)
        elif name == "enter" and cat:
            st = self.snd.setting(cat)
            self.snd.set(cat, voice=VOICES[(VOICES.index(st["voice"]) + 1) % len(VOICES)])
            self.snd.play(cat, force=True)
        elif name == "space":
            self.snd.play(cat or "msg", force=True)
        else:
            return False
        return True

    def sounds_view(self, d):
        on = self.cfg.get("sound", True)
        self.text(d, (6, 18), "Sounds", self.f10b, ACC)
        self.text(d, (W - 6, 19), ("S: all sounds %s" % ("ON" if on else "OFF")), self.f9,
                  GOOD if on else BAD, "ra")
        rows = [("Master volume", None, int(self.cfg.get("master_volume", 70)))]
        for cat, label in SOUND_CATS:
            st = self.snd.setting(cat) if self.snd else DEFAULT_SOUNDS[cat]
            rows.append((label, st["voice"], st["vol"]))
        self.sel = max(0, min(self.sel, len(rows) - 1))
        y0, rh = 31, self.R(11)
        vx = 6 + max(d.textlength(r[0], font=self.f9) for r in rows) + 8
        bx = vx + max(d.textlength(v, font=self.f9) for v in VOICES) + 8
        pw = d.textlength("100%", font=self.f9) + 10
        step = max(4, min(9, int((W - 6 - pw - bx) // 10)))
        for i, (label, voice, vol) in enumerate(rows):
            y = y0 + i * rh
            if i == self.sel:
                d.rectangle([0, y - 1, W, y + rh - 2], fill=SEL)
            elif i % 2 == 0:
                d.rectangle([0, y - 1, W, y + rh - 2], fill=STRIPE)
            off = voice == "Off" or vol == 0
            self.text(d, (6, y - 1), label, self.f9, DIM if off else (ACC if i == 0 else TXT))
            if voice is not None:
                self.text(d, (vx, y - 1), voice, self.f9, DIM if off else NODEC)
            for k in range(10):
                fill = (GOOD if i else ACC) if (k < vol // 10 and not off) else OFF
                d.rectangle([bx + k * step, y + 1, bx + k * step + step - 3, y + 7], fill=fill)
            self.text(d, (W - 6, y - 1), "off" if off else "%d%%" % vol, self.f9, DIM, "ra")

    def radio_key(self, name, ch):
        """Keys on the Radio screen. Returns True if handled."""
        sdr = self.sdr
        if self.fix_serials:
            if name == "y":
                import subprocess
                self.fix_serials = False
                self.toast = ("Writing serials... then replug", time.time())
                threading.Thread(target=lambda: subprocess.run(
                    ["sudo", "-n", SDR_HELPER, "serials", str(len(sdr.dongles))],
                    capture_output=True, timeout=120), daemon=True).start()
            elif name in ("n", "esc"):
                self.fix_serials = False
            return True
        if name == "tab":
            self.rpage = (self.rpage + 1) % len(self.RADIO_PAGES)
            self.sel = 0
            return True
        pg = self.rpage
        if pg == 0:
            if name in ("enter", "space") and sdr.dongles:
                dg = sdr.dongles[min(self.sel, len(sdr.dongles) - 1)]
                cur = sdr.role(dg["serial"])
                nxt = SDR_ROLES[(SDR_ROLES.index(cur) + 1) % len(SDR_ROLES)]
                sdr.set_role(dg["serial"], nxt)
                self.toast = ("%s: %s" % (dg["serial"], ROLE_LABEL[nxt]), time.time())
                return True
            if name == "e" and sdr.duplicate_serials():
                self.fix_serials = True
                return True
        elif pg == 1:
            if name == "l":
                sdr.noaa_listen = not sdr.noaa_listen
                return True
            if name == "c":
                sdr.noaa_freq = 0
                self.cfg["noaa_freq"] = 0
                save_config(self.cfg)
                sdr.restart_role("noaa")
                self.toast = ("Rescanning weather stations", time.time())
                return True
        elif pg == 5:
            if name == "enter":
                sdr.air_idx = self.sel
                sdr.restart_role("airband")
                return True
            if name == "l":
                sdr.air_listen = not sdr.air_listen
                return True
            if name in ("-", "="):
                sq = int(self.cfg.get("airband_squelch", 120)) + (-10 if name == "-" else 10)
                self.cfg["airband_squelch"] = max(0, min(500, sq))
                save_config(self.cfg)
                sdr.restart_role("airband")
                return True
        elif pg == 6:
            if name in (";", ".", "up", "down"):
                step = -1 if name in (";", "up") else 1
                sdr.spec_band = (sdr.spec_band + step) % len(SPECTRUM_BANDS)
                sdr.restart_role("spectrum")
                return True
            if name == "f":
                self.spec_hunt = not self.spec_hunt
                self.toast = ("Signal hunt %s" % ("on - follow the clicks" if self.spec_hunt else "off"),
                              time.time())
                return True
        return False

    # ---- SDR radio pages
    def _sdr_for(self, role):
        if not self.sdr:
            return None
        return next((d for d in self.sdr.dongles if self.sdr.role(d["serial"]) == role), None)

    def _need(self, d, role, extra=""):
        self.text(d, (W // 2, 70), "No dongle is set to %s" % ROLE_LABEL[role], self.f10b, WARN, "mm")
        self.text(d, (W // 2, 86), "Open the Dongles page (TAB) and give one this job.", self.f9, DIM, "mm")
        if extra:
            self.text(d, (W // 2, 100), extra, self.f9, DIM, "mm")

    def radio(self, d):
        x = 4
        for i, n in enumerate(self.RADIO_PAGES):
            on = i == self.rpage
            w = d.textlength(n, font=self.f9) + 6
            if on:
                d.rectangle([x - 1, 18, x + w - 3, 29], fill=SEL)
            self.text(d, (x + 2, 18), n, self.f9, ACC if on else DIM)
            x += w
        if not self.sdr:
            return
        [self.r_dongles, self.r_weather, self.r_sensors, self.r_aprs, self.r_sondes, self.r_airband,
         self.r_spectrum][self.rpage](d)

    def _rows(self, d, items, rowfn, y0=33, rh=12):
        rh = self.R(rh)
        rows = (H - 16 - y0) // rh
        self.sel = max(0, min(self.sel, max(0, len(items) - 1)))
        top = max(0, min(self.sel - rows + 1, len(items) - rows)) if self.rpage == 0 else \
            max(0, min(self.sel, max(0, len(items) - rows)))
        for i, it in enumerate(items[top:top + rows]):
            y = y0 + i * rh
            if self.rpage == 0 and top + i == self.sel:
                d.rectangle([0, y - 1, W, y + rh - 2], fill=SEL)
            elif i % 2 == 0:
                d.rectangle([0, y - 1, W, y + rh - 2], fill=STRIPE)
            rowfn(d, y, it)

    def r_dongles(self, d):
        ds = self.sdr.dongles
        if self.fix_serials:
            lines = ["Give each dongle its own serial number?", "",
                     "Some dongles ship with the same serial, so Gravy",
                     "can't tell them apart. This writes GRAVY001, GRAVY002...",
                     "into each one's memory (any scans pause).",
                     "Unplug and replug them afterwards."]
            for i, t in enumerate(lines):
                self.text(d, (W // 2, 40 + i * 13), t, self.f10b if i == 0 else self.f9,
                          ACC if i == 0 else TXT, "mm")
            return
        if not ds:
            self.paras(d, 8, 38, ["No RTL-SDR dongles found.", "",
                                  "Plug them into the USB-A port (use a powered hub for more than one) "
                                  "and run once:  sudo sh install-sdr.sh"], self.f10b, TXT)
            return

        def row(d, y, dg):
            r = self.sdr.role(dg["serial"])
            self.text(d, (4, y), self.fit(d, dg["serial"], self.f10b, 66), self.f10b)
            self.text(d, (72, y), self.fit(d, dg["product"], self.f9, 74), self.f9, DIM)
            self.text(d, (150, y), ROLE_LABEL[r], self.f10b if r != "off" else self.f10, ACC if r != "off" else DIM)
            st = self.sdr.status.get(dg["serial"], "")
            if r in SERVICE_ROLES:
                st = "system service"
            self.text(d, (W - 4, y + 1), self.fit(d, st, self.f9, 70), self.f9, DIM, "ra")
        self._rows(d, ds, row)
        if self.sdr.duplicate_serials():
            self.text(d, (6, H - 28), "Two dongles share a serial - press E to fix", self.f9, BAD)

    def r_weather(self, d):
        dg = self._sdr_for("noaa")
        if not dg:
            return self._need(d, "noaa", "Then it finds your local NOAA station by itself.")
        f = self.sdr.noaa_freq
        self.text(d, (6, 32), ("NOAA Weather Radio %.3f MHz" % f) if f else "Finding your station...",
                  self.f10b, ACC)
        self.text(d, (W - 6, 33), "listening" if self.sdr.noaa_listen else "speaker off", self.f9,
                  GOOD if self.sdr.noaa_listen else DIM, "ra")
        alerts = list(reversed(self.sdr.weather))
        if not alerts:
            self.text(d, (W // 2, 90), "No alerts heard. Warnings show here with a siren.", self.f9, DIM, "mm")
            return

        def row(d, y, a):
            c = BAD if a["level"] == "warning" else WARN if a["level"] == "watch" else DIM
            self.text(d, (4, y), datetime.fromtimestamp(a["t"]).strftime("%H:%M"), self.f9, DIM)
            self.text(d, (38, y), self.fit(d, a["event"], self.f10b, 170), self.f10b, c)
            left = a["minutes"] - (time.time() - a["t"]) / 60
            exp = ("%dm left" % left) if left > 0 else "expired"
            self.text(d, (W - 4, y + 1), "%s · %d cnty · %s" % (a["sender"].split("/")[0], len(a["fips"]), exp),
                      self.f9, DIM, "ra")
        self._rows(d, alerts, row, y0=46)

    def r_sensors(self, d):
        dg = self._sdr_for("ism")
        if not dg and not self.sdr.sensors:
            return self._need(d, "ism", "Hears tire sensors, weather stations, doorbells, remotes.")
        items = sorted(self.sdr.sensors.values(), key=lambda e: -e["t"])
        tp = sum(1 for e in items if e["type"] == "TPMS")
        self.text(d, (6, 32), "%d sensors heard · %d tire sensors (~%d cars)" % (len(items), tp, (tp + 3) // 4),
                  self.f9, ACC)

        def row(d, y, e):
            tpms = e["type"] == "TPMS"
            self.text(d, (4, y), self.fit(d, e["model"], self.f10b, 110), self.f10b, WARN if tpms else TXT)
            self.text(d, (118, y), self.fit(d, e["id"], self.f9, 56), self.f9, DIM)
            dd = e.get("data", {})
            bits = []
            if "temperature_C" in dd:
                bits.append("%.0f°F" % (dd["temperature_C"] * 9 / 5 + 32))
            elif "temperature_F" in dd:
                bits.append("%.0f°F" % dd["temperature_F"])
            if "humidity" in dd:
                bits.append("%s%%" % dd["humidity"])
            if "pressure_kPa" in dd:
                bits.append("%.0f psi" % (dd["pressure_kPa"] * 0.145038))
            elif "pressure_PSI" in dd:
                bits.append("%.0f psi" % dd["pressure_PSI"])
            if dd.get("battery_ok") == 0:
                bits.append("low batt")
            self.text(d, (178, y), self.fit(d, " ".join(bits), self.f9, 100), self.f9)
            ago = int(time.time() - e["t"])
            self.text(d, (W - 4, y), "%ds" % ago if ago < 120 else "%dm" % (ago // 60), self.f9, DIM, "ra")
        self._rows(d, items, row, y0=46)

    def r_aprs(self, d):
        dg = self._sdr_for("aprs")
        items = sorted(self.sdr.aprs.values(), key=lambda e: -e["t"])
        if not dg and not items:
            return self._need(d, "aprs", "Listens on 144.390 MHz for ham position reports.")
        self.text(d, (6, 32), "APRS 144.390 MHz · %d stations" % len(items), self.f9, ACC)

        def row(d, y, e):
            wx = e.get("sym", "")[-1:] == "_"
            self.text(d, (4, y), self.fit(d, e["name"], self.f10b, 84), self.f10b, BLUE if wx else TXT)
            if e.get("dist_km") is not None:
                self.text(d, (92, y), "%.1f mi" % (e["dist_km"] * 0.621371), self.f9, BLUE)
            elif e.get("lat") is None:
                self.text(d, (92, y), "no pos", self.f9, OFF)
            self.text(d, (140, y), self.fit(d, ("WX " if wx else "") + e["raw"], self.f9, 150), self.f9, DIM)
            ago = int(time.time() - e["t"])
            self.text(d, (W - 4, y), "%ds" % ago if ago < 120 else "%dm" % (ago // 60), self.f9, DIM, "ra")
        self._rows(d, items, row, y0=46)

    def r_sondes(self, d):
        items = sorted(self.sdr.sondes.values(), key=lambda e: -e["t"])
        dg = self._sdr_for("sonde")
        if not dg and not items:
            return self._need(d, "sonde", "The Weather Service launches balloons about twice a day.")
        self.text(d, (6, 32), "Weather balloons 400-406 MHz · %d heard" % len(items), self.f9, ACC)
        if not items:
            self.text(d, (W // 2, 90), "Listening... launches are usually around 5-6 am and pm", self.f9, DIM, "mm")
            return
        arrows = "↑↗→↘↓↙←↖"

        def row(d, y, e):
            ph = e.get("phase", "")
            c = BAD if ph == "landed?" else WARN if ph == "falling" else TXT
            self.text(d, (4, y), self.fit(d, e["id"], self.f10b, 70), self.f10b, c)
            self.text(d, (78, y), "%d ft" % (e["alt"] * 3.28084), self.f9)
            self.text(d, (132, y), ph, self.f9, c)
            if e.get("dist_km") is not None:
                self.text(d, (180, y), "%.1f mi %s" % (e["dist_km"] * 0.621371,
                                                     arrows[int(((e.get("bearing", 0) + 22.5) % 360) // 45)]),
                          self.f9, BLUE)
            ago = int(time.time() - e["t"])
            self.text(d, (W - 4, y), "%ds" % ago if ago < 120 else "%dm" % (ago // 60), self.f9, DIM, "ra")
        self._rows(d, items, row, y0=46)

    def r_airband(self, d):
        dg = self._sdr_for("airband")
        presets = self.cfg.get("airband", [])
        self.text(d, (6, 32), "Airband (AM)  squelch %d  %s" % (int(self.cfg.get("airband_squelch", 120)),
                                                              "· speaker on" if self.sdr.air_listen else "· muted"),
                  self.f9, ACC)
        if not dg:
            return self._need(d, "airband", "Add your airport's frequencies in config.json.")

        def row(d, y, pr):
            i = presets.index(pr)
            on = i == self.sdr.air_idx % max(1, len(presets))
            self.text(d, (4, y), "▶" if on else " ", self.f9, GOOD)
            self.text(d, (16, y), "%.3f" % pr[1], self.f10b, GOOD if on else TXT)
            self.text(d, (70, y), self.fit(d, pr[0], self.f10, 200), self.f10, TXT if on else DIM)
            if i == self.sel:
                self.text(d, (W - 4, y), "◀", self.f9, ACC, "ra")
        self._rows(d, presets, row, y0=46)

    def r_spectrum(self, d):
        import numpy as np
        name = SPECTRUM_BANDS[self.sdr.spec_band][0]
        dg = self._sdr_for("spectrum")
        self.text(d, (6, 32), "%s  %.1f-%.1f MHz" % (name, SPECTRUM_BANDS[self.sdr.spec_band][1],
                                                    SPECTRUM_BANDS[self.sdr.spec_band][2]), self.f9, ACC)
        if not dg:
            return self._need(d, "spectrum", "Shows where signals are - and finds hidden transmitters.")
        rows = self.sdr.spec.rows[-100:]
        x0, y0, wpx, hpx = 4, 46, W - 8, 92
        d.rectangle([x0 - 1, y0 - 1, x0 + wpx, y0 + hpx], outline=OFF)
        if not rows:
            self.text(d, (W // 2, 90), "Waiting for the first sweep...", self.f9, DIM, "mm")
            return
        n = min(len(r) for r in rows)
        a = np.array([r[:n] for r in rows], dtype=float)
        floor, top = np.percentile(a, 15), max(np.percentile(a, 15) + 6, a.max())
        v = np.clip((a - floor) / (top - floor), 0, 1)
        idx = np.linspace(0, n - 1, wpx).astype(int)
        v = v[:, idx]
        stops = np.array([BG, BLUE, ACC, BAD], dtype=float)
        pos = v * (len(stops) - 1)
        lo = np.floor(pos).astype(int).clip(0, len(stops) - 2)
        fr = (pos - lo)[..., None]
        rgb = stops[lo] * (1 - fr) + stops[lo + 1] * fr
        img = Image.fromarray(rgb.astype("uint8")[::-1], "RGB")   # newest sweep on top
        img = img.resize((wpx, hpx), Image.NEAREST)
        d._image.paste(img, (x0, y0))
        f, db = self.sdr.spec.peak()
        if f:
            self.text(d, (W - 6, 32), "peak %.3f MHz %.0f dB%s" % (f, db, "  HUNT" if self.spec_hunt else ""),
                      self.f9, BAD if self.spec_hunt else TXT, "ra")
            px = x0 + (f * 1e6 - self.sdr.spec.f0) / max(1, self.sdr.spec.f1 - self.sdr.spec.f0) * wpx
            d.polygon([(px - 3, y0 - 6), (px + 3, y0 - 6), (px, y0 - 1)], fill=BAD)

    # ---- fox hunt
    def _target_from_selection(self):
        if not self.list_items:
            return None
        it = self.list_items[min(self.sel, len(self.list_items) - 1)]
        if isinstance(it, dict):              # alerts row
            if not it.get("mac"):
                return None
            return dict(mac=it["mac"], kind=it.get("kind", "bt"), label=it["label"],
                        name=it.get("name", ""))
        kind = "wifi" if self.screen == 1 else "bt"
        return dict(mac=it.mac, kind=kind, label=it.tag or ("WiFi" if kind == "wifi" else "Bluetooth"),
                    name=it.name or "")

    def _hunt_reading(self):
        """(rssi, last_heard) for the hunt target, or (None, 0)."""
        h = self.hunt
        if not h:
            return None, 0
        with self.s.lock:
            for tbl in (self.s.wifi, self.s.bt):
                x = tbl.get(h["mac"])
                if x:
                    return x.rssi, x.last
            nb = self.s.notable.get(h["mac"])
            if nb:
                return nb["rssi"], nb["last"]
            fl = self.s.flock.get(h["mac"])
            if fl:
                return fl[0]["rssi"], fl[1]
        return None, 0

    def _hunt_sample(self):
        rssi, last = self._hunt_reading()
        if rssi is not None and last > self.hunt_last:
            self.hunt_last = last
            self.hunt_hist.append((last, rssi))
            del self.hunt_hist[:-120]
        return rssi, last

    def hunt_view(self, d):
        if not self.hunt:
            self.paras(d, 10, 24, ["Fox hunt", "",
                                   "Pick a device on the WiFi, Bluetooth or Alerts list, press right (C) "
                                   "and choose \"Fox-hunt it\" (or press Shift+F).", "",
                                   "Gravy shows its signal big and clicks faster the closer you get, "
                                   "like a Geiger counter."])
            return
        rssi, last = self._hunt_sample()
        now = time.time()
        age = now - last if last else 999
        h = self.hunt
        self.text(d, (6, 20), self.fit(d, h["label"] + ("  " + h["name"] if h["name"] else ""),
                                       self.f10b, 230), self.f10b, ACC)
        self.text(d, (W - 6, 21), h["mac"], self.f9, DIM, "ra")
        if rssi is None:
            self.text(d, (W // 2, 80), "Waiting to hear it...", self.f12b, DIM, "mm")
            return
        stale = age > 5
        # big number + words
        col = DIM if stale else (BAD if rssi > -55 else WARN if rssi > -70 else BLUE)
        self.text(d, (10, 36), "%d" % rssi, self.f28b, col)
        self.text(d, (10 + d.textlength("%d" % rssi, font=self.f28b) + 4, 52), "dBm", self.f9, DIM)
        word = ("lost it" if stale else "RIGHT HERE" if rssi > -45 else "hot" if rssi > -55 else
                "warm" if rssi > -67 else "cool" if rssi > -78 else "cold")
        self.text(d, (10, 70), word, self.f12b, col)
        vals = [v for _, v in self.hunt_hist]
        peak = max(vals) if vals else rssi
        trend = ""
        if len(vals) >= 6:
            a, b = sum(vals[-3:]) / 3, sum(vals[-6:-3]) / 3
            trend = "▲ closer" if a - b >= 2 else "▼ farther" if b - a >= 2 else "= steady"
        self.text(d, (110, 40), "peak %d" % peak, self.f10, DIM)
        self.text(d, (110, 54), trend, self.f10, GOOD if trend.startswith("▲") else
                  BAD if trend.startswith("▼") else DIM)
        self.text(d, (110, 68), "heard %ds ago" % age if age < 999 else "", self.f9,
                  WARN if stale else DIM)
        # meter
        mx, my, mw = 200, 40, 112
        frac = max(0.0, min(1.0, (rssi + 100) / 65.0))
        d.rectangle([mx, my, mx + mw, my + 34], outline=OFF)
        segs = 14
        for i in range(segs):
            on = i < int(frac * segs + 0.5)
            c = (BLUE if i < 5 else WARN if i < 10 else BAD) if on and not stale else OFF
            x0 = mx + 3 + i * (mw - 6) / segs
            d.rectangle([x0, my + 3, x0 + (mw - 6) / segs - 2, my + 31], fill=c)
        # sparkline of the last readings
        gx, gy, gw, gh = 10, 92, W - 20, 46
        d.rectangle([gx, gy, gx + gw, gy + gh], outline=OFF)
        hist = self.hunt_hist[-60:]
        if len(hist) >= 2:
            pts = []
            for i, (_, v) in enumerate(hist):
                x = gx + 2 + i * (gw - 4) / max(1, len(hist) - 1)
                y = gy + gh - 2 - (max(-100, min(-30, v)) + 100) / 70.0 * (gh - 4)
                pts.append((x, y))
            d.line(pts, fill=ACC, width=2)
        self.text(d, (gx + 3, gy + 1), "-30", self.f9, DIM)
        self.text(d, (gx + 3, gy + gh - 11), "-100", self.f9, DIM)

    def start_hunt(self):
        t = self._target_from_selection()
        if not t:
            self.toast = ("Pick a device first (; .)", time.time())
            return
        self.hunt = t
        self.hunt_hist, self.hunt_last = [], 0.0
        self.screen = 9
        self.toast = ("Hunting %s" % (t["name"] or t["mac"][-8:]), time.time())

    def toggle_ignore(self):
        t = self._target_from_selection()
        if not t:
            return
        ig = self.cfg.setdefault("ignore", [])
        if t["mac"] in ig:
            ig.remove(t["mac"])
            self.toast = ("Not ignoring %s" % t["mac"][-8:], time.time())
        else:
            ig.append(t["mac"])
            with self.s.lock:
                self.s.notable.pop("follow:" + t["mac"], None)
            self.toast = ("Ignoring %s (your gear)" % t["mac"][-8:], time.time())
        save_config(self.cfg)

    def radar(self, d):
        cx, cy, r = 84, 87, 64
        now = time.time()
        # rings and cross hairs
        for k in (1, 2, 3):
            rr = r * k / 3
            d.ellipse([cx - rr, cy - rr, cx + rr, cy + rr], outline=OFF)
        d.line([cx - r, cy, cx + r, cy], fill=OFF)
        d.line([cx, cy - r, cx, cy + r], fill=OFF)
        # sweep with a fading trail
        ang = (now * 180) % 360
        for i in range(14):
            a = math.radians(ang - i * 3)
            c = tuple(int(o + (g - o) * (1 - i / 14) ** 2) for o, g in zip(BG, GOOD))
            d.line([cx, cy, cx + r * math.cos(a), cy + r * math.sin(a)], fill=c, width=2 if i == 0 else 1)
        # blips: angle from the MAC address, distance from signal strength
        with self.s.lock:
            fresh = list(self.s.fresh[-120:])
        cols = {"wifi": BLUE, "bt": GOOD, "flock": BAD}
        fresh = [f for f in fresh if not f[2].startswith("ADSB:")]
        for t, kind, mac, rssi, node in fresh:
            if kind.startswith("notable:"):
                cols[kind] = self.cat_col(kind.split(":", 1)[1])
            age = now - t
            if age > 90:
                continue
            h = int(mac.replace(":", "")[-6:] or "0", 16)
            a = math.radians(h % 360)
            dist = r * min(1.0, max(0.12, (-rssi - 30) / 65.0))
            x, y = cx + dist * math.cos(a), cy + dist * math.sin(a)
            col = NODEC if node else cols.get(kind, TXT)
            fade = max(0.25, 1 - age / 90)
            col = tuple(int(o + (c - o) * fade) for o, c in zip(BG, col))
            notable = kind == "flock" or kind.startswith("notable")
            rad = 4 if age < 1.5 and int(now * 6) % 2 == 0 else (3 if notable else 2)
            if notable:
                rad += 1
                d.polygon([(x, y - rad), (x + rad, y), (x, y + rad), (x - rad, y)], fill=col)
            else:
                d.ellipse([x - rad, y - rad, x + rad, y + rad], fill=col)
            if age < 2:
                ring = 3 + age * 6
                d.ellipse([x - ring, y - ring, x + ring, y + ring], outline=col)
        d.ellipse([cx - 2, cy - 2, cx + 2, cy + 2], fill=ACC)
        # right side: counts and recent finds
        x0 = 162
        self.text(d, (x0, 21), "New this session", self.f9, DIM)
        for i, (lab, k, c) in enumerate((("WiFi", "wifi", BLUE), ("BT", "bt", GOOD), ("Flock", "flock", BAD))):
            self.text(d, (x0 + i * 52, 32), str(self.counts[k]), self.f12b, c)
            self.text(d, (x0 + i * 52, 46), lab, self.f9, DIM)
        y = 62
        with self.s.lock:
            names = {}
            for f in fresh[-8:][::-1]:
                tbl = self.s.wifi if f[1] == "wifi" else self.s.bt
                seen = tbl.get(f[2])
                names[f] = (seen.name if seen and seen.name else f[2][-8:])
        for f in fresh[-7:][::-1]:
            t, kind, mac, rssi, node = f
            c = NODEC if node else cols.get(kind, TXT)
            if now - t > 3:
                c = tuple(int(o + (cc - o) * 0.6) for o, cc in zip(BG, c))
            self.text(d, (x0, y), "%4d" % rssi, self.f9, c)
            label = "FLOCK" if kind == "flock" else names.get(f, mac[-8:])
            if kind.startswith("notable"):
                nb = self.s.notable.get(mac)
                label = nb["sig"]["label"] if nb else label
            lx = x0 + d.textlength("-100", font=self.f9) + 4
            self.text(d, (lx, y), self.fit(d, label, self.f9, W - lx - 4), self.f9, c)
            y += self.R(11)
            if y > H - 16 - self.R(11):
                break
        if not fresh:
            self.text(d, (x0, 70), "Start a scan (SPACE)", self.f9, DIM)
            self.text(d, (x0, 82), "and new finds blip", self.f9, DIM)
            self.text(d, (x0, 94), "here with a click.", self.f9, DIM)
        if self.snd and not self.snd.ok:
            self.text(d, (x0, H - 28), "no speaker (aplay missing)", self.f9, WARN)

    def _mask(self, v):
        if not v:
            return "(not set)"
        return v if len(v) <= 8 else v[:4] + "…" + v[-4:]

    def upload(self, d):
        if self.keyedit is not None:
            self.text(d, (6, 21), "Upload keys", self.f10b, ACC)
            self.text(d, (W - 6, 22), "wigle.net/account  wdgwars.pl/profile", self.f9, DIM, "ra")
            for i, (k, label) in enumerate(self.KEY_FIELDS):
                y = 38 + i * 36
                on = i == self.keyedit
                self.text(d, (6, y), label, self.f9, ACC if on else DIM)
                d.rectangle([4, y + 12, W - 4, y + 28], fill=SEL if on else PANEL)
                v = self.keybuf.get(k, "")
                if on:
                    shown = v + ("_" if int(time.time() * 2) % 2 else " ")
                    while shown and d.textlength(shown, font=self.f10) > W - 16:
                        shown = shown[1:]
                else:
                    shown = self._mask(v)
                self.text(d, (8, y + 14), shown, self.f10, TXT if v or on else DIM)
            return
        ready = self.up.sites_ready()
        x = 6
        for site in ("wigle", "wdgwars"):
            ok = site in ready
            lab = "%s %s" % (SITES[site], "ready" if ok else "no key")
            self.text(d, (x, 20), ("● " if ok else "○ ") + lab, self.f10, GOOD if ok else DIM)
            x += d.textlength("● " + lab, font=self.f10) + 14
        status = self.up.status
        if self.up.busy:
            status = ("◐◓◑◒"[int(time.time() * 4) % 4]) + " " + status
        if status:
            self.text(d, (6, H - 28), self.fit(d, status, self.f9, 308), self.f9,
                      WARN if self.up.busy else ACC)
        files = self.up.files()
        if not files:
            self.text(d, (W // 2, 80), "No logs yet - go wardriving first", self.f10, DIM, "mm")
            return
        y0, rh = 35, self.R(12)
        rows = (H - 30 - y0) // rh
        self.sel = max(0, min(self.sel, len(files) - 1))
        self.scroll = max(0, min(self.sel, max(0, len(files) - rows)))
        for i, f in enumerate(files[self.scroll:self.scroll + rows]):
            y = y0 + i * rh
            if i % 2 == 0:
                d.rectangle([0, y - 1, W, y + rh - 2], fill=STRIPE)
            n = f["name"]
            try:
                when = datetime.strptime(n.split("-", 1)[1][:15], "%Y%m%d-%H%M%S").strftime("%b %d %H:%M")
            except (ValueError, IndexError):
                when = n
            self.text(d, (6, y), ("✈ " if f.get("adsb") else "") + when, self.f9,
                      BLUE if f.get("adsb") else TXT)
            self.text(d, (100, y), "%d %s" % (f["rows"], "planes" if f.get("adsb") else "rows"), self.f9, DIM)
            if f["active"] or f["rows"] == 0:
                self.text(d, (W - 6, y), "recording" if f["active"] else "empty", self.f9,
                          WARN if f["active"] else DIM, "ra")
                continue
            for j, site in enumerate(("wigle", "wdgwars")):
                if f.get("adsb") and site == "wigle":
                    self.text(d, (214, y), "W n/a", self.f9, OFF)
                    continue
                done = site in f["done"]
                lab = ("W" if site == "wigle" else "D") + (" ✓" if done else " –")
                self.text(d, (214 + j * 50, y), lab, self.f9, GOOD if done else DIM)

    def draw_menu(self, d):
        self.text(d, (8, 21), "Choose a scan mode", self.f10b, ACC)
        y0, rh = 35, self.R(12)
        rows = (H - 14 - y0) // rh
        top = max(0, min(self.menu_sel - rows + 1, len(MODES) - rows))
        top = max(0, min(top, self.menu_sel))
        for i, (name, _cmd, desc) in enumerate(MODES[top:top + rows]):
            idx = top + i
            y = y0 + i * rh
            if idx == self.menu_sel:
                d.rectangle([2, y - 1, W - 2, y + rh - 2], fill=SEL)
            self.text(d, (6, y), "●" if idx == self.mode else " ", self.f9, ACC)
            self.text(d, (16, y), name, self.f10b if idx == self.menu_sel else self.f10)
            self.text(d, (106, y), self.fit(d, desc, self.f9, 208), self.f9, DIM)

    def maxlen(self):
        return 150 if self.m.net == "meshcore" else 200

    # ---- Terminus chat shortcuts: in the DM with Terminus, with the message box empty,
    #   P ping   S status   L last   H help   -> Terminus's radio commands
    #   R        MeshCore route: auto (own radio first) / always through Terminus
    #   E        emoji picker
    TERMINUS_CMDS = {"p": "ping", "s": "status", "l": "last", "h": "help"}
    TERMINUS_HINT = "P ping  S status  L last  H help  R route  E emoji"

    def is_terminus_peer(self, peer=None):
        peer = peer or self.dm_peer
        if not peer:
            return False
        t = getattr(self.m, "terminus", None)
        rk = getattr(t, "radio_key", "") if t else ""
        return (bool(rk) and str(peer.get("key", "")).startswith(rk[:12])) or \
            str(peer.get("name", "")).lower() == "terminus"

    def _terminus_self_contact(self):
        """Terminus's own entry from the hub (when going through it over Tailscale)."""
        t = getattr(self.m, "terminus", None)
        if t is not None and t.state == "connected" and t.radio_key:
            return dict(key=t.radio_key, name="Terminus")
        return None

    def open_terminus_chat(self):
        """Home > Terminus: the DM with Terminus, where P S L H R E are shortcuts."""
        c = self.terminus_contact() or self._terminus_self_contact()
        if c is None:
            self.toast = ("Terminus not in contacts and not reachable", time.time())
            return
        if self.m.net != "meshcore":
            self.m.switch("meshcore")
        self.go_home()
        self.open_dm(c)

    def terminus_key(self, k):
        if k in self.TERMINUS_CMDS:
            self.terminus_cmd(self.TERMINUS_CMDS[k])
        elif k == "r":
            self.toggle_route()
        elif k == "e":
            self.emoji_open()

    def toggle_route(self):
        hub = self.m
        t = getattr(hub, "terminus", None)
        if t is None or not self.cfg.get("lora_terminus", True):
            self.toast = ("Terminus link is off (lora_terminus)", time.time())
            return
        self.cfg["lora_route"] = "auto" if self.cfg.get("lora_route") == "terminus" else "terminus"
        save_config(self.cfg)
        if self.cfg["lora_route"] == "terminus":
            msg = ("MeshCore: always via Terminus" if t.state == "connected"
                   else "Via Terminus once it's reachable (%s)" % t.state)
        else:
            msg = "MeshCore: own radio first"
        self.toast = (msg, time.time())

    def terminus_contact(self):
        """Terminus as a MeshCore contact of our own radio: dict(key, name) or None."""
        t = getattr(self.m, "terminus", None)
        rk = getattr(t, "radio_key", "") if t else ""
        link = self.m.link_for("meshcore") if hasattr(self.m, "link_for") else None
        if link is None or link is t:
            return None
        for c in link.list_contacts():
            if (rk and str(c.get("key", "")).startswith(rk[:12])) or str(c.get("name", "")).lower() == "terminus":
                return dict(key=c["key"], name=c.get("name") or "Terminus")
        return None

    def terminus_cmd(self, cmd):
        hub = self.m
        t = getattr(hub, "terminus", None)
        link = hub.link_for("meshcore") if hasattr(hub, "link_for") else None
        if link is not None and link is not t and link.state == "connected":
            # Our own radio: DM the command to Terminus; its answer comes back in that chat.
            c = self.terminus_contact()
            if c is None:
                self.toast = ("Terminus isn't in this radio's contacts", time.time())
                return
            if hub.net != "meshcore":
                hub.net = "meshcore"
            self.open_dm(c)
            hub.send(cmd, peer=c["key"], peer_name=c["name"])
            self.toast = ("Sent %s to Terminus over LoRa" % cmd, time.time())
            return
        if t is None or t.state != "connected":
            self.toast = ("No MeshCore radio and Terminus not reachable", time.time())
            return
        # Through Terminus over Tailscale: ask the hub, show the answer on a page.
        threading.Thread(target=self._terminus_http_cmd, args=(t, cmd), daemon=True).start()
        self.toast = ("Asking Terminus (%s)..." % cmd, time.time())

    def _terminus_http_cmd(self, t, cmd):
        rows = []
        try:
            t0 = time.monotonic()
            code, d = t._http("/api/status?last=%d" % (5 if cmd == "last" else 3))
            ms = (time.monotonic() - t0) * 1000
            if code != 200:
                raise OSError("hub answered %s" % code)
            if cmd == "ping":
                rows.append(("k", "Terminus answered over Tailscale in %.0f ms." % ms, None))
                rows.append(("t", "This goes over the internet, not LoRa, so there's no radio signal "
                             "to report. With the cap's radio on, P pings Terminus over LoRa.", None))
            elif cmd == "status":
                rows.append(("k", d.get("status", "?"), None))
            elif cmd == "last":
                heard = d.get("last") or []
                if not heard:
                    rows.append(("t", "Terminus hasn't heard anything yet.", None))
                for m in heard:
                    rows.append(("k", "%s %s" % (m.get("t", ""), m.get("where", "")), None))
                    rows.append(("t", m.get("text", ""), None))
            else:
                rows.append(("h", "Shortcuts", None))
                rows.append(("t", "In the chat with Terminus, with the message box empty:", None))
                for k, v in (("P", "ping"), ("S", "status: uptime, load, services"),
                             ("L", "last: what Terminus heard lately"), ("H", "this help"),
                             ("R", "MeshCore route: own radio first / always via Terminus"),
                             ("E", "emoji picker")):
                    rows.append(("k", "%s  %s" % (k, v), None))
                rows.append(("t", "With a MeshCore radio on (the cap), these go to Terminus as DMs over "
                             "LoRa and the answer comes back in that chat. Through Terminus (no radio, "
                             "or R) they're answered over Tailscale here.", None))
        except Exception as e:  # noqa: BLE001
            rows = [("t", "Couldn't reach Terminus: %s" % str(e)[:80], None)]
        self.open_detail("Terminus: %s" % cmd, rows)

    # ---- emoji picker (chat: → opens it). Recent picks first, then Squatch Mesh's popular
    # list, then the rest of its 272, like the picker on the pager.
    EMOJI_COLS = 12

    def emoji_order(self):
        out, seen = [], set()
        for cp in list(self.cfg.get("emoji_recent", []))[:11] + list(EMOJI_POPULAR) + list(EMOJI_CP):
            if cp in EMOJI_SET and cp not in seen:
                seen.add(cp)
                out.append(cp)
        return out

    def emoji_open(self):
        self.emoji_sel = 0

    def emoji_key(self, name, ch):
        order = self.emoji_order()
        n, c = len(order), self.EMOJI_COLS
        k = {"w": "up", "s": "down", "a": "left", "d": "right"}.get(ch or "", name)
        if name in ("esc", "backspace") or (ch or "") == "q":
            self.emoji_sel = None
        elif k == "up":
            self.emoji_sel = max(0, self.emoji_sel - c)
        elif k == "down":
            self.emoji_sel = min(n - 1, self.emoji_sel + c)
        elif k == "left":
            self.emoji_sel = max(0, self.emoji_sel - 1)
        elif k == "right":
            self.emoji_sel = min(n - 1, self.emoji_sel + 1)
        elif name in ("enter", "space"):
            cp = order[self.emoji_sel]
            e = chr(cp)
            if self.used() + len(e.encode("utf-8")) <= self.maxlen():
                self.compose += e
                rec = [cp] + [x for x in self.cfg.get("emoji_recent", []) if x != cp]
                self.cfg["emoji_recent"] = rec[:11]
                save_config(self.cfg)
            else:
                self.toast = ("Message is full", time.time())
            self.emoji_sel = None
        return True

    def emoji_draw(self, d):
        order = self.emoji_order()
        c, cell, px = self.EMOJI_COLS, 26, 20
        y0, y1 = 31, H - 31
        rows = (y1 - y0 - 12) // cell
        sel = min(self.emoji_sel, len(order) - 1)
        top = max(0, sel // c - rows + 1)          # keep the selected row on screen
        d.rectangle([0, y0, W, y1], fill=PANEL)
        x0 = (W - c * cell) // 2
        for r in range(rows):
            for col in range(c):
                i = (top + r) * c + col
                if i >= len(order):
                    break
                x, y = x0 + col * cell, y0 + 2 + r * cell
                if i == sel:
                    d.rectangle([x, y, x + cell - 2, y + cell - 2], outline=ACC, width=2)
                im = Emoji.img(order[i], px)
                if im is not None:
                    d._image.paste(im, (x + (cell - 1 - im.width) // 2, y + (cell - 1 - im.height) // 2), im)
        self.text(d, (4, y1 - 11), "Emoji %d/%d   arrows move  ENTER insert  ESC close" % (sel + 1, len(order)),
                  self.f9, DIM)

    def used(self):
        """Bytes the message takes on air (an emoji is 4); the limit counts these."""
        return len(self.compose.encode("utf-8"))

    # ---- keys
    def _key_screen(self, name, ch, loop, biscuit):
        """name: key name ('a', '1', 'space', 'enter', 'esc', 'up', ...);
        ch: printable character with shift applied, or None. Returns False to quit."""
        if time.time() - self.start < SPLASH_LEN:      # any key skips the start screen
            self.start = 0
            return True
        self.cycle_t = time.time()                     # using the keyboard holds the current screen
        if self.screen == 11 and not self.menu and self.sdr and self.radio_key(name, ch):
            return True
        if self.screen == 12 and not self.menu and self.snd and self.sound_key(name):
            return True
        if self.screen == 3 and self.ota_form is not None:     # firmware update form
            f = self.ota_form
            if f.get("confirm"):
                if name == "y":
                    self.cfg["ota_ssid"] = f["ssid"]
                    save_config(self.cfg)
                    asyncio.run_coroutine_threadsafe(
                        biscuit.ota_start(f["ssid"], f["pw"], f["channel"]), loop)
                    self.toast = ("Update started", time.time())
                    self.ota_form = None
                elif name in ("n", "esc"):
                    self.ota_form = None
                return True
            fld = ("ssid", "pw", None)[f["field"]]
            if name == "esc":
                self.ota_form = None
            elif name in ("tab", "down"):
                f["field"] = (f["field"] + 1) % 3
            elif name == "up":
                f["field"] = (f["field"] - 1) % 3
            elif name == "enter":
                if not f["ssid"]:
                    self.toast = ("Enter the Wi-Fi name", time.time())
                    f["field"] = 0
                elif f["field"] < 2:
                    f["field"] += 1
                else:
                    f["confirm"] = True
            elif fld is None:
                if name in ("space", "b", "left", "right"):
                    f["channel"] = "beta" if f["channel"] == "prod" else "prod"
            elif name == "backspace":
                f[fld] = f[fld][:-1]
            elif ch and len(f[fld]) < 64:
                f[fld] += ch
            return True
        if self.screen == 3 and not self.menu and (name in ("u", "v", "r") or
                                                    (name == "c" and biscuit.ota_active)):
            if name == "v":
                self.health_nodes = not self.health_nodes
                self.sel = 0
            elif name == "r" and biscuit.client:
                asyncio.run_coroutine_threadsafe(biscuit.poll_status(), loop)
                asyncio.run_coroutine_threadsafe(biscuit.read_settings(), loop)
            elif name == "c" and biscuit.ota_active:
                asyncio.run_coroutine_threadsafe(biscuit.ota_cancel(), loop)
                self.toast = ("Cancelling update...", time.time())
            elif name == "u":
                if biscuit.state != "connected":
                    self.toast = ("Biscuit not connected", time.time())
                elif biscuit.ota_active:
                    self.toast = ("Update already running", time.time())
                else:
                    self.ota_form = dict(ssid=self.cfg.get("ota_ssid") or self.current_wifi(),
                                         pw="", channel="prod", field=0, confirm=False)
                    if self.ota_form["ssid"]:
                        self.ota_form["field"] = 1
            return True
        if self.screen == 6 and self.keyedit is not None:     # typing upload keys
            fld = self.KEY_FIELDS[self.keyedit][0]
            if name == "esc":
                self.keyedit = None
            elif name in ("tab", "down"):
                self.keyedit = (self.keyedit + 1) % len(self.KEY_FIELDS)
            elif name == "up":
                self.keyedit = (self.keyedit - 1) % len(self.KEY_FIELDS)
            elif name == "enter":
                for k, _ in self.KEY_FIELDS:
                    self.cfg[k] = self.keybuf.get(k, "").strip()
                save_config(self.cfg)
                self.keyedit = None
                self.toast = ("Keys saved", time.time())
            elif name == "backspace":
                self.keybuf[fld] = self.keybuf.get(fld, "")[:-1]
            elif ch and ch != " " and len(self.keybuf.get(fld, "")) < 128:
                self.keybuf[fld] = self.keybuf.get(fld, "") + ch
            return True
        if self.screen == 6 and not self.menu and name in ("u", "w", "d", "k"):
            if name == "k":
                self.keybuf = {k: self.cfg.get(k, "") for k, _ in self.KEY_FIELDS}
                self.keyedit = 0
            elif self.b.running_cmd and not self.up.files():
                self.toast = ("Stop the scan first", time.time())
            else:
                self.up.upload_pending({"u": None, "w": "wigle", "d": "wdgwars"}[name])
            return True
        if self.screen == 5 and not self.menu:          # chat: keys type text
            if name == "esc":
                self.screen = 0
            elif name == "tab":
                self.m.switch()
                self.toast = ("Switching to %s..." % NETS[self.m.net], time.time())
            elif name == "enter":
                if self.compose.strip():
                    if self.is_terminus_peer() and self.m.link_for("meshcore") is getattr(self.m, "terminus", None):
                        self.toast = ("Going through Terminus: use P S L H here", time.time())
                    elif self.m.state == "connected":
                        if self.dm_peer:
                            self.m.send(self.compose, peer=self.dm_peer["key"], peer_name=self.dm_peer["name"])
                        else:
                            self.m.send(self.compose)
                        self.compose = ""
                        self.chat_scroll = 0
                    else:
                        self.toast = ("LoRa not connected", time.time())
            elif name == "backspace":
                self.compose = self.compose[:-1]
            elif name == "up":
                self.chat_scroll += 1
            elif name == "down":
                self.chat_scroll = max(0, self.chat_scroll - 1)
            elif name == "right":                       # emoji picker
                self.emoji_open()
            elif ch and not self.compose and ch.lower() in "pslhre" and self.is_terminus_peer():
                self.terminus_key(ch.lower())           # Terminus chat: letters are shortcuts
            elif ch and self.used() + len(ch.encode("utf-8")) <= self.maxlen():
                self.compose += ch
            return True
        if not self.menu and self.cycle_key(name, ch):
            return True
        if name in ("q", "esc"):
            return False
        if self.menu:
            if name in ("up", ";"):
                self.menu_sel = (self.menu_sel - 1) % len(MODES)
            elif name in ("down", "."):
                self.menu_sel = (self.menu_sel + 1) % len(MODES)
            elif name == "enter":
                changed = self.menu_sel != self.mode
                self.mode = self.menu_sel
                self.menu = False
                if biscuit.running_cmd and changed and self.use_local():
                    self.local.stop()
                    self.local.start(MODES[self.mode][1], loop)
                    biscuit.running_cmd = MODES[self.mode][1]
                elif biscuit.running_cmd and changed:
                    asyncio.run_coroutine_threadsafe(biscuit.start(MODES[self.mode][1]), loop)
            elif name in ("m", "backspace"):
                self.menu = False
            return True
        if name in ("1", "2", "3", "4", "5", "6", "7", "8", "9", "0"):
            self.screen = 9 if name == "0" else int(name) - 1
            self.scroll = 0
            self.sel = 0
            if self.screen == 3 and biscuit.client:
                asyncio.run_coroutine_threadsafe(biscuit.read_settings(), loop)
                asyncio.run_coroutine_threadsafe(biscuit.poll_status(), loop)
        elif name == "m":
            self.menu = True
            self.menu_sel = self.mode
        elif name == "n":
            self.m.switch()
            self.toast = ("LoRa: switching to %s" % NETS[self.m.net], time.time())
        elif name == "a":
            self.screen = 10
            self.sel = 0
        elif name == "r":
            self.screen = 11
            self.sel = 0
        elif name == "v":
            self.screen = 12
            self.sel = 0
        elif name == "f" and self.screen in (1, 2, 8):
            self.start_hunt()
        elif name == "f" and self.screen == 9:
            self.hunt = None
            self.toast = ("Hunt stopped", time.time())
        elif name == "i" and self.screen in (1, 2, 8):
            self.toggle_ignore()
        elif name == "z" and self.screen == 4:
            fx = self.g.snapshot()
            if not fx.valid:
                self.toast = ("Need a GPS fix first", time.time())
            else:
                zs = self.cfg.setdefault("privacy_zones", [])
                nm = "Home" if not zs else "Zone %d" % (len(zs) + 1)
                zs.append(dict(name=nm, lat=round(fx.lat, 6), lon=round(fx.lon, 6), radius_m=300))
                save_config(self.cfg)
                self.toast = ("%s added (300 m)" % nm, time.time())
        elif name == "x" and self.screen == 4:
            fx = self.g.snapshot()
            zs = self.cfg.get("privacy_zones", [])
            here = self.s.zone_at(fx)
            if here:
                self.cfg["privacy_zones"] = [z for z in zs if z.get("name") != here]
                save_config(self.cfg)
                self.toast = ("Removed %s" % here, time.time())
            else:
                self.toast = ("Not inside a zone", time.time())
        elif name == "s":
            self.cfg["sound"] = not self.cfg.get("sound", True)
            save_config(self.cfg)
            self.toast = ("Sound %s" % ("on" if self.cfg["sound"] else "off"), time.time())
            if self.cfg["sound"] and self.snd:
                self.snd.play("wifi")
        elif name == "t":
            nxt = THEME_ORDER[(THEME_ORDER.index(self.theme) + 1) % len(THEME_ORDER)]
            self.set_theme(nxt)
            self.cfg["theme"] = nxt
            save_config(self.cfg)
            self.toast = ("%s theme" % THEME["LABEL"], time.time())
        elif name == "space" and self.use_local():
            lc = self.local
            if lc.running:
                lc.stop()
                biscuit.running_cmd = ""
                self.toast = ("Stopped scanning", time.time())
            else:
                cmd = MODES[self.mode][1]
                lc.start(cmd, loop)
                biscuit.running_cmd = cmd                 # so the screens show "scanning"
                note = ""
                if cmd == "wardrive5g":
                    note = " (2.4 GHz only - 5 GHz needs the Biscuit)"
                elif cmd not in ("wardriveall", "wardrive", "btwardrive"):
                    note = " (Wi-Fi + Bluetooth only)"
                self.toast = ("Scanning with the Cardputer" + note, time.time())
        elif name == "space":
            if biscuit.running_cmd:
                asyncio.run_coroutine_threadsafe(biscuit.stop(), loop)
            elif biscuit.state == "connected":
                asyncio.run_coroutine_threadsafe(biscuit.start(MODES[self.mode][1]), loop)
            elif biscuit.state == "off":
                self.toast = ("Biscuit search is off (Settings)", time.time())
            else:
                self.toast = ("Biscuit not connected yet", time.time())
        elif name in ("up", ";"):
            self.sel = max(0, self.sel - 1)
        elif name in ("down", "."):
            self.sel += 1
        elif name in (",", "left"):
            self.sel = max(0, self.sel - 9)
        elif name in ("/", "right"):
            self.sel += 9
        return True


# ---------------------------------------------------------------- keyboard
NAMED = {"KEY_SPACE": "space", "KEY_ENTER": "enter", "KEY_KPENTER": "enter", "KEY_ESC": "esc",
         "KEY_GRAVE": "esc", "KEY_UP": "up", "KEY_DOWN": "down", "KEY_LEFT": "left",
         "KEY_RIGHT": "right", "KEY_BACKSPACE": "backspace", "KEY_DELETE": "backspace",
         "KEY_TAB": "tab"}
PUNCT = {"KEY_MINUS": ("-", "_"), "KEY_EQUAL": ("=", "+"), "KEY_LEFTBRACE": ("[", "{"),
         "KEY_RIGHTBRACE": ("]", "}"), "KEY_BACKSLASH": ("\\", "|"), "KEY_SEMICOLON": (";", ":"),
         "KEY_APOSTROPHE": ("'", '"'), "KEY_COMMA": (",", "<"), "KEY_DOT": (".", ">"),
         "KEY_SLASH": ("/", "?")}
SHIFT_DIGITS = dict(zip("1234567890", "!@#$%^&*()"))
SHIFTS = {"KEY_LEFTSHIFT", "KEY_RIGHTSHIFT"}


def decode_key(name, shift, caps):
    """Map an evdev key name to (name, printable char or None)."""
    if name in NAMED:
        n = NAMED[name]
        return n, (" " if n == "space" else None)
    if name in PUNCT:
        lo, hi = PUNCT[name]
        return lo, hi if shift else lo
    if name.startswith("KEY_") and len(name) == 5:
        c = name[4]
        if c.isalpha():
            up = shift != caps
            return c.lower(), c.upper() if up else c.lower()
        if c.isdigit():
            return c, SHIFT_DIGITS[c] if shift else c
    return None, None


class Keyboard(threading.Thread):
    def __init__(self, q):
        super().__init__(daemon=True)
        self.q = q
        self.devs = []
        self.shift = False
        self.caps = False
        self.stop_flag = False
        self.esc_down = 0.0
        self.esc_fired = False

    def _tick_esc(self):
        """Keyboards that don't auto-repeat: notice a long ESC hold while it's still held."""
        if self.esc_down and not self.esc_fired and time.monotonic() - self.esc_down >= 1.5:
            self.esc_fired = True
            self.q.put(("quit", None))

    def _open(self, evdev, ecodes):
        for p in evdev.list_devices():
            try:
                dev = evdev.InputDevice(p)
                caps = dev.capabilities().get(ecodes.EV_KEY, [])
                if ecodes.KEY_A in caps and ecodes.KEY_SPACE in caps:
                    if "tca8418" in dev.name.lower():
                        try:
                            dev.grab()   # keep keys away from the launcher while we run
                        except OSError:
                            pass
                    self.devs.append(dev)
                else:
                    dev.close()
            except OSError:
                continue

    def run(self):
        try:
            import evdev
            from evdev import ecodes
        except ImportError:
            log_err("keyboard: python3-evdev is missing")
            return
        import select
        while not self.stop_flag:
            if not self.devs:                    # none yet, or it dropped out: look again
                self._open(evdev, ecodes)
                if not self.devs:
                    time.sleep(1)
                    continue
                self.shift = False
            self._tick_esc()
            try:
                r, _, _ = select.select(self.devs, [], [], 0.2)
            except (OSError, ValueError):
                self._drop_all()
                continue
            for dev in r:
                try:
                    for ev in dev.read():
                        if ev.type != ecodes.EV_KEY:
                            continue
                        name = ecodes.KEY.get(ev.code)
                        if isinstance(name, list):
                            name = name[0]
                        if not name:
                            continue
                        if name in SHIFTS:
                            self.shift = ev.value != 0
                            continue
                        if name in ("KEY_ESC", "KEY_GRAVE"):          # hold ESC ~1.5 s = quit Gravy
                            if ev.value == 1:
                                self.esc_down = time.monotonic()
                                self.esc_fired = False
                            elif self.esc_down and not self.esc_fired and \
                                    time.monotonic() - self.esc_down >= 1.5:
                                self.esc_fired = True
                                self.q.put(("quit", None))
                                continue
                            if ev.value == 0:
                                self.esc_down = 0.0
                                continue
                            if ev.value == 2:
                                continue                      # no repeated ESC presses
                        if ev.value not in (1, 2):
                            continue
                        if name == "KEY_CAPSLOCK":
                            if ev.value == 1:
                                self.caps = not self.caps
                            continue
                        k, ch = decode_key(name, self.shift, self.caps)
                        if k:
                            self.q.put((k, ch))
                except BlockingIOError:
                    continue
                except OSError:
                    log_err("keyboard dropped out; reconnecting")
                    self._drop_all()
                    break

    def _drop_all(self):
        for d in self.devs:
            try:
                d.close()
            except OSError:
                pass
        self.devs = []

    def release(self):
        for d in self.devs:
            try:
                d.ungrab()
            except OSError:
                pass


# ---------------------------------------------------------------- main
LOG_PATH = os.path.expanduser("~/gravy.log")


def log_err(where, exc=None):
    """Write a timestamped error to gravy.log (stderr goes there) instead of dying."""
    import traceback
    try:
        stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        if exc is None:
            body = traceback.format_exc()
        else:
            body = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        sys.stderr.write("[%s] %s\n%s\n" % (stamp, where, body.rstrip()))
        sys.stderr.flush()
    except Exception:  # noqa: BLE001
        pass


def install_crash_logging():
    """Make sure nothing can end Gravy without saying why in gravy.log."""
    import atexit
    import faulthandler
    import signal
    import threading as _th
    try:
        faulthandler.enable(file=sys.stderr, all_threads=True)    # low-level crashes
    except Exception:  # noqa: BLE001
        pass

    def thread_hook(args):
        if args.exc_type is SystemExit:
            log_err("a background task called exit() in thread %s - ignored"
                    % (args.thread.name if args.thread else "?"), args.exc_value)
            return
        log_err("crash in background thread %s" % (args.thread.name if args.thread else "?"), args.exc_value)
    _th.excepthook = thread_hook

    def on_signal(sig, _frame):
        sys.stderr.write("[%s] Gravy got signal %s - quitting\n" % (datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                                                  signal.Signals(sig).name))
        sys.stderr.flush()
        raise KeyboardInterrupt
    for sg in (signal.SIGTERM, signal.SIGHUP):
        try:
            signal.signal(sg, on_signal)
        except (ValueError, OSError):
            pass

    def at_exit():
        sys.stderr.write("[%s] Gravy exited (%s)\n" % (datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                                        EXIT_REASON[0]))
        sys.stderr.flush()
    atexit.register(at_exit)


EXIT_REASON = ["unknown"]


def trim_log(limit=512 * 1024):
    """Keep gravy.log from growing forever: drop it back to the last ~100 KB."""
    try:
        if os.path.getsize(LOG_PATH) > limit:
            with open(LOG_PATH, "rb") as f:
                f.seek(-100 * 1024, 2)
                tail = f.read()
            with open(LOG_PATH, "wb") as f:
                f.write(b"...older lines trimmed...\n" + tail)
    except OSError:
        pass


async def main_async(args):
    cfg = load_config()
    if args.gps:
        cfg["gps"] = args.gps
    if args.gps_port:
        cfg["gps_port"] = args.gps_port
    if args.theme:
        cfg["theme"] = args.theme
    gps = GPS(cfg)
    store = Store(cfg)
    biscuit = Biscuit(cfg, store, gps)
    mesh = MeshHub(cfg)
    gps.fallback = mesh.board_position
    adsb = ADSB(cfg, store, gps)
    snd = Sound(cfg)
    sdr = SDRManager(cfg, store, gps, snd)
    wifi = WifiControl(cfg)
    up = Uploader(cfg, store, adsb)
    up.wifi = wifi
    ui = UI(biscuit, store, gps, mesh, cfg, up, snd, adsb, sdr)
    ui.wifictl = wifi
    local = LocalScanner(cfg, store, gps)
    local.wifictl = wifi
    ui.local = local
    threading.Thread(target=wifi.apply_mode, daemon=True).start()
    adsb.start()
    sdr.start()
    keys = queue.Queue()
    gps.start()
    mesh.start()
    kb = Keyboard(keys)
    kb.start()
    fb = FrameBuffer(args.fb or find_fb())
    backlight_on()
    loop = asyncio.get_running_loop()
    trim_log()
    sys.stderr.write("[%s] Gravy %s started\n" % (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), APP_VERSION))
    sys.stderr.flush()

    def on_loop_error(_loop, context):
        exc = context.get("exception")
        if isinstance(exc, (BrokenPipeError, ConnectionResetError)):
            return              # Bluetooth link dropped mid-write; the Biscuit loop reconnects by itself
        log_err("background: %s" % context.get("message", ""), exc) if exc else None
    loop.set_exception_handler(on_loop_error)

    ble = asyncio.ensure_future(biscuit.run())
    last_frame = None
    last_draw = 0.0
    last_key = 0.0
    bad_frames = 0
    last_light = 0.0

    def draw():
        nonlocal last_frame
        img = ui.render()
        raw = img.tobytes()
        if raw != last_frame:           # only push to the screen when something changed
            fb.show(img)
            last_frame = raw

    try:
        while True:
            quit_now = pressed = False
            if ui.dark and not keys.empty():           # screen was off: a key only wakes it
                while not keys.empty():
                    if keys.get()[0] == "quit":
                        quit_now = True
                        EXIT_REASON[0] = "quit key: ESC held"
                ui.wake()
                pressed = True
            while not keys.empty():
                name, ch = keys.get()
                pressed = True
                ui.last_input = time.time()
                try:
                    if not ui.key(name, ch, loop, biscuit):
                        quit_now = True
                        EXIT_REASON[0] = "quit key: %s" % ("ESC held" if name == "quit" else name)
                except Exception as e:  # noqa: BLE001
                    log_err("key %r on screen %s" % (name, ui.SCREENS[ui.screen]))
                    ui.toast = ("Oops: %s" % str(e)[:28], time.time())
            if quit_now:
                break
            try:
                ui.tick()
            except Exception:  # noqa: BLE001
                log_err("tick")
            now = time.time()
            if now - last_light > 1:
                last_light = now
                try:
                    ui.power_tick()     # brightness, screen-off timer (the launcher can't see our keys)
                except Exception:  # noqa: BLE001
                    log_err("power")
            if pressed:
                last_key = now
            gap = 0.1 if now - last_key < 1.5 else ui.frame_interval()
            if not ui.dark and (pressed or now - last_draw >= gap):
                last_draw = now
                try:
                    await loop.run_in_executor(None, draw)    # draw off the main loop so Bluetooth keeps up
                    bad_frames = 0
                except Exception as e:  # noqa: BLE001
                    bad_frames += 1
                    log_err("drawing screen %s" % ui.SCREENS[ui.screen])
                    ui.toast = ("Screen error: %s" % str(e)[:24], time.time())
                    if bad_frames >= 3:                  # this screen keeps failing: go somewhere safe
                        ui.menu = False
                        ui.goto(0)
                        bad_frames = 0
            await asyncio.sleep(0.04)
    finally:
        if biscuit.running_cmd and biscuit.client:
            try:
                await asyncio.wait_for(biscuit.command("stopscan"), 2)
            except Exception:  # noqa: BLE001
                pass
        biscuit.stop_flag = True
        gps.stop_flag = True
        mesh.stop_flag = True
        adsb.stop_flag = True
        adsb.write()
        sdr.stop_flag = True
        with sdr.lock:
            for ser in list(sdr.procs):
                sdr._kill(ser)
        store.log.close()
        try:
            await asyncio.wait_for(ble, 4)
        except Exception:  # noqa: BLE001
            ble.cancel()
        try:
            local.stop()
        except Exception:  # noqa: BLE001
            pass
        kb.stop_flag = True
        kb.release()
        try:
            wifi.restore()
        except Exception:  # noqa: BLE001
            pass
        fb.clear()


def main():
    ap = argparse.ArgumentParser(description=APP_NAME)
    ap.add_argument("--fb", help="framebuffer device (default: auto)")
    ap.add_argument("--gps", choices=["auto", "cap", "usb", "none"], help="GPS source")
    ap.add_argument("--gps-port", help="force GPS serial port")
    ap.add_argument("--theme", choices=THEME_ORDER, help="start with this theme")
    args = ap.parse_args()
    install_crash_logging()
    try:
        asyncio.run(main_async(args))
    except KeyboardInterrupt:
        EXIT_REASON[0] = "interrupted"
    except BaseException as e:  # noqa: BLE001
        EXIT_REASON[0] = "crash: %s" % type(e).__name__
        log_err("Gravy crashed", e)
        raise


if __name__ == "__main__":
    main()
