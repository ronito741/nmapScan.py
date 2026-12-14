#!/usr/bin/env python3
import html
import ipaddress
import json
import os
import queue
import random
import re
import resource
import socket
import ssl
import struct
import threading
import time
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from tkinter import filedialog, messagebox, ttk

MAX_FD = 1024
try:
    s, h = resource.getrlimit(resource.RLIMIT_NOFILE)
    if s < 8192:
        resource.setrlimit(resource.RLIMIT_NOFILE, (min(8192, h), h))
    MAX_FD, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
except Exception:
    pass


def safe_workers(requested: int, min_floor: int = 1) -> int:
    return max(min_floor, min(requested, MAX_FD // 4))


IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0

OUI_VENDORS = {
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "28:CD:C1": "Raspberry Pi",
    "2C:CF:67": "Raspberry Pi",
    "00:0C:29": "VMware",
    "00:50:56": "VMware",
    "08:00:27": "VirtualBox",
    "52:54:00": "QEMU / KVM",
    "00:15:5D": "Microsoft Hyper-V",
    "24:0A:C4": "Espressif (IoT)",
    "30:AE:A4": "Espressif (IoT)",
    "A4:CF:12": "Espressif (IoT)",
    "EC:FA:BC": "Espressif (IoT)",
    "78:8A:20": "Ubiquiti",
    "F0:9F:C2": "Ubiquiti",
    "24:5A:4C": "Ubiquiti",
    "74:83:C2": "Ubiquiti",
    "3C:22:FB": "Apple",
    "A4:83:E7": "Apple",
    "F0:18:98": "Apple",
    "00:1B:63": "Apple",
    "00:1E:65": "Intel",
    "3C:F0:11": "Intel",
    "8C:8D:28": "Intel",
    "A4:C3:F0": "Intel",
    "50:C7:BF": "TP-Link",
    "C0:25:E9": "TP-Link",
    "98:DA:C4": "TP-Link",
    "20:4E:7F": "Netgear",
    "A0:40:A0": "Netgear",
    "00:14:22": "Dell",
    "F8:BC:12": "Dell",
    "00:26:B9": "Dell",
    "3C:D9:2B": "HP",
    "94:57:A5": "HP",
    "BC:14:EF": "Samsung",
    "50:01:BB": "Samsung",
    "F4:42:8F": "Samsung",
    "00:1A:A1": "Cisco",
    "00:26:99": "Cisco",
}


def lookup_vendor(mac: str) -> str:
    if not mac or mac == "-":
        return "-"
    return OUI_VENDORS.get(mac.upper()[:8], "Unknown")


TCP_PROBES = {
    "http": (
        b"GET / HTTP/1.1\r\nHost: {host}\r\n"
        b"User-Agent: DeepPyMap/6.1\r\nConnection: close\r\n\r\n"
    ),
    "redis": b"INFO server\r\n",
    "smtp": b"EHLO deeppymap.local\r\n",
    "docker": (
        b"GET /version HTTP/1.1\r\nHost: {host}\r\n"
        b"Connection: close\r\n\r\n"
    ),
}

UDP_PROBES = {
    53: (
        b"\xaa\xaa\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x07version\x04bind\x00\x00\x10\x00\x03"
    ),
    69: b"\x00\x01nonexistent\x00octet\x00",
    111: (
        b"\x80\x00\x00\x28\x72\xfe\x1d\x13\x00\x00\x00\x00"
        b"\x00\x00\x00\x02\x00\x01\x86\xa0\x00\x00\x00\x02"
        b"\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x00"
    ),
    123: b"\x1b" + 47 * b"\x00",
    137: (
        b"\x82\x28\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01"
    ),
    161: (
        b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x04"
        b"\x71\xb4\xb5\x68\x02\x01\x00\x02\x01\x00\x30\x0b"
        b"\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00"
    ),
    500: (
        b"\x00" * 16 + b"\x01\x10\x02\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x30\x00\x00\x00\x14\x00\x00\x00\x01"
        b"\x00\x00\x00\x01\x00\x00\x00\x08\x01\x01\x00\x00"
    ),
    1900: (
        b"M-SEARCH * HTTP/1.1\r\nHOST:239.255.255.250:1900\r\n"
        b'MAN:"ssdp:discover"\r\nST:ssdp:all\r\nMX:1\r\n\r\n'
    ),
    5353: (
        b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01"
    ),
    11211: b"\x00\x00\x00\x00\x00\x01\x00\x00stats\r\n",
}

SIGS = [
    (r"OpenSSH[_\s]+([\d\.p]+)", "OpenSSH"),
    (r"Apache/([\d\.]+)", "Apache httpd"),
    (r"nginx/([\d\.]+)", "nginx"),
    (r"Microsoft-IIS/([\d\.]+)", "Microsoft IIS"),
    (r"Cloudflare", "Cloudflare"),
    (r"vsFTPd ([\d\.]+)", "vsFTPd"),
    (r"ProFTPD ([\d\.]+)", "ProFTPD"),
    (r"Postfix", "Postfix"),
    (r"redis_version:([\d\.]+)", "Redis"),
    (r"MariaDB|([\d\.]+)-MariaDB", "MariaDB"),
    (r"PostgreSQL", "PostgreSQL"),
    (r"Dropbear sshd ([\d\.]+)", "Dropbear"),
    (r"lighttpd/([\d\.]+)", "lighttpd"),
    (r"Docker/([\d\.]+)", "Docker Engine"),
    (r"Jetty\(([\d\.]+)", "Eclipse Jetty"),
    (r"Werkzeug/([\d\.]+)", "Python Werkzeug"),
    (r"Express", "Node.js Express"),
]

WEB_PORTS = [
    80, 81, 443, 591, 2375, 2376, 3000, 3001, 4443, 5000, 5001,
    6443, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 9443, 10250,
]
DB_PORTS = [
    21, 22, 23, 25, 53, 88, 110, 111, 135, 139, 143, 389, 445,
    465, 587, 636, 993, 995, 1433, 1521, 2049, 2375, 3306, 3389,
    5432, 5900, 5985, 5986, 6379, 9200, 11211, 27017,
]
QUICK_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
    443, 445, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443,
]


def parse_ports(raw: str) -> list[int]:
    pset = set()
    for part in raw.split(","):
        part = part.strip()
        if "-" in part:
            try:
                a, b = map(int, part.split("-", 1))
                pset.update(range(max(1, min(a, b)), min(65535, max(a, b)) + 1))
            except ValueError:
                pass
        elif part.isdigit() and 1 <= int(part) <= 65535:
            pset.add(int(part))
    return sorted(pset)


def detect_network():
    gw, local_ip, cidr, prefix_len = None, None, None, 24
    routes = []
    try:
        with open("/proc/net/route", "r", encoding="utf-8") as f:
            for line in f.readlines()[1:]:
                parts = line.strip().split()
                if len(parts) >= 8:
                    routes.append(parts)
                    if parts[1] == "00000000" and gw is None:
                        gw = socket.inet_ntoa(struct.pack("<L", int(parts[2], 16)))
    except Exception:
        pass

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((gw or "8.8.8.8", 80))
            local_ip = s.getsockname()[0]
    except Exception:
        pass

    if local_ip and routes:
        try:
            ip_obj = ipaddress.IPv4Address(local_ip)
            for parts in routes:
                dest_hex, mask_hex = parts[1], parts[7]
                if dest_hex == "00000000":
                    continue
                net_ip = socket.inet_ntoa(struct.pack("<L", int(dest_hex, 16)))
                mask_ip = socket.inet_ntoa(struct.pack("<L", int(mask_hex, 16)))
                cand = ipaddress.IPv4Network(f"{net_ip}/{mask_ip}", strict=False)
                if ip_obj in cand and 8 <= cand.prefixlen <= 30:
                    prefix_len = cand.prefixlen
                    break
        except Exception:
            pass

    if local_ip:
        try:
            cidr = str(ipaddress.ip_network(f"{local_ip}/{prefix_len}", strict=False))
        except Exception:
            pass
    return local_ip, gw, cidr


def read_arp_table():
    arp = {}
    try:
        with open("/proc/net/arp", "r", encoding="utf-8") as f:
            for line in f.readlines()[1:]:
                p = line.split()
                if len(p) >= 4 and p[3] != "00:00:00:00:00:00":
                    arp[p[0]] = p[3].upper()
    except Exception:
        pass
    return arp


def icmp_ping(ip, timeout=0.4):
    if not IS_ROOT or ":" in ip:
        return False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as s:
            s.settimeout(timeout)
            pid = os.getpid() & 0xFFFF
            hdr = struct.pack("!BBHHH", 8, 0, 0, pid, 1)
            data = b"DeepPyMapPing"
            pkt = hdr + data
            chk = 0
            for i in range(0, len(pkt), 2):
                w = (pkt[i] << 8) + (pkt[i + 1] if i + 1 < len(pkt) else 0)
                chk += w
            chk = (chk >> 16) + (chk & 0xFFFF)
            chk += chk >> 16
            chk = ~chk & 0xFFFF
            pkt = struct.pack("!BBHHH", 8, 0, chk, pid, 1) + data
            s.sendto(pkt, (ip, 0))
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                rem = max(0.05, deadline - time.monotonic())
                s.settimeout(rem)
                rec, addr = s.recvfrom(1024)
                if addr[0] == ip and len(rec) >= 28 and rec[20] == 0:
                    return True
    except Exception:
        return False
    return False


def fast_rdns(ip_addr: str, timeout: float = 0.3) -> str:
    result = ["-"]

    def _lookup():
        try:
            result[0] = socket.gethostbyaddr(ip_addr)[0]
        except Exception:
            pass

    t = threading.Thread(target=_lookup, daemon=True)
    t.start()
    t.join(timeout)
    return result[0]


def resolve_target(target):
    infos = socket.getaddrinfo(target, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    for fam, _, _, _, sockaddr in infos:
        if fam == socket.AF_INET:
            return sockaddr[0], socket.AF_INET
    fam, _, _, _, sockaddr = infos[0]
    return sockaddr[0], fam


def guess_os(banners, ports):
    c = " ".join(banners).lower()
    if "ubuntu" in c:
        return "Linux (Ubuntu)", "High"
    if "debian" in c:
        return "Linux (Debian)", "High"
    if any(k in c for k in ("centos", "red hat", "el7", "el8", "el9", "rocky")):
        return "Linux (RHEL)", "High"
    if "microsoft-iis" in c or "windows" in c or 3389 in ports or 445 in ports:
        return "Microsoft Windows", "High"
    if "dropbear" in c:
        return "Embedded Linux (Router / IoT)", "High"
    if 22 in ports:
        return "Unix / Linux (SSH)", "Medium"
    if 80 in ports or 443 in ports:
        return "Linux / Network Appliance", "Low"
    return "Unknown (No OS signature)", "None"


def probe_tls(ip, fam, host, port, timeout):
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    is_ip = re.match(r"^[\d\.:a-fA-F]+$", host) is not None
    sni = None if is_ip else host
    try:
        with socket.socket(fam, socket.SOCK_STREAM) as raw:
            raw.settimeout(timeout)
            raw.connect((ip, port))
            with ctx.wrap_socket(raw, server_hostname=sni) as tls:
                cipher = tls.cipher()
                cert = tls.getpeercert()
                cn = next(
                    (
                        v
                        for r in (cert or {}).get("subject", ())
                        for k, v in r
                        if k == "commonName"
                    ),
                    "",
                )
                issuer_cn = next(
                    (
                        v
                        for r in (cert or {}).get("issuer", ())
                        for k, v in r
                        if k == "commonName"
                    ),
                    "",
                )
                not_after = (cert or {}).get("notAfter", "")
                info = {
                    "tls_version": tls.version() or "unknown",
                    "cipher": cipher[0] if cipher else "unknown",
                    "cn": cn,
                    "issuer": issuer_cn,
                    "not_after": not_after,
                    "banner": "",
                }
                try:
                    tls.settimeout(timeout)
                    req = TCP_PROBES["http"].replace(
                        b"{host}", host.encode("utf-8", "ignore")
                    )
                    tls.sendall(req)
                    resp = tls.recv(4096)
                    if resp:
                        info["banner"] = resp.decode("utf-8", "ignore")
                except Exception:
                    pass
                return info
    except Exception:
        return None


def fingerprint(ip, fam, host, port, timeout, deep=True):
    res = {
        "port": port,
        "proto": "tcp",
        "state": "open",
        "service": "unknown",
        "product": "",
        "banner": "",
        "full_banner": "",
        "title": "",
        "tls": None,
        "findings": [],
    }
    try:
        res["service"] = socket.getservbyport(port, "tcp")
    except OSError:
        pass
    if not deep:
        return res

    raw, tls = "", probe_tls(ip, fam, host, port, timeout)
    if tls:
        res["tls"] = {
            "tls_version": tls["tls_version"],
            "cipher": tls["cipher"],
            "cn": tls["cn"],
            "issuer": tls.get("issuer", ""),
            "not_after": tls.get("not_after", ""),
        }
        if tls["banner"]:
            raw = tls["banner"]
            if res["service"] == "unknown":
                res["service"] = "https"
        if tls["tls_version"] in ("TLSv1", "TLSv1.1", "SSLv3"):
            res["findings"].append(
                ("HIGH", f"Deprecated TLS supported: {tls['tls_version']}")
            )
        c_up = tls["cipher"].upper()
        if any(w in c_up for w in ("RC4", "3DES", "DES", "NULL", "EXPORT", "MD5")):
            res["findings"].append(
                ("HIGH", f"Weak TLS cipher negotiated: {tls['cipher']}")
            )
        if tls.get("cn") and tls.get("issuer") and tls["cn"] == tls["issuer"]:
            res["findings"].append(("LOW", "Self-signed TLS certificate detected"))
        if tls.get("not_after"):
            try:
                exp_dt = datetime.strptime(tls["not_after"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                if exp_dt < datetime.now(timezone.utc):
                    res["findings"].append(("MEDIUM", f"TLS certificate expired ({tls['not_after']})"))
            except Exception:
                pass

    if not raw:
        if port == 2375:
            order = ["docker", "http"]
        elif port in WEB_PORTS or res["service"] in ("http", "http-alt"):
            order = ["http"]
        elif port == 6379:
            order = ["redis"]
        elif port in (25, 587):
            order = ["smtp"]
        else:
            order = ["passive", "http"]

        for mode in order:
            try:
                with socket.socket(fam, socket.SOCK_STREAM) as s:
                    if mode == "passive":
                        s.settimeout(min(0.45, timeout))
                        s.connect((ip, port))
                        d = s.recv(2048)
                    else:
                        s.settimeout(timeout)
                        s.connect((ip, port))
                        pay = (
                            TCP_PROBES[mode].replace(
                                b"{host}", host.encode("utf-8", "ignore")
                            )
                            if mode in ("http", "docker")
                            else TCP_PROBES[mode]
                        )
                        s.sendall(pay)
                        d = s.recv(4096)
                    if d:
                        raw = d.decode("utf-8", "ignore")
                        break
            except Exception:
                continue

    clean = re.sub(r"[^\x20-\x7e\r\n]", "", raw)
    lines = [l.strip() for l in clean.splitlines() if l.strip()]
    title_m = re.search(r"<title[^>]*>(.*?)</title>", clean, re.I | re.S)
    if title_m:
        res["title"] = re.sub(r"\s+", " ", title_m.group(1)).strip()[:60]

    res["banner"] = " | ".join(lines[:3])[:140]
    res["full_banner"] = clean[:2000]

    for pat, name in SIGS:
        m = re.search(pat, clean, re.I)
        if m:
            res["product"] = f"{name} {m.group(1) if m.lastindex else ''}".strip()
            break

    if port == 2375 and "ApiVersion" in clean:
        res["findings"].append(("CRITICAL", "Unauthenticated Docker API exposed"))
    if port == 6379 and "redis_version" in clean:
        res["findings"].append(("CRITICAL", "Unauthenticated Redis exposed"))
    if port == 21 and "220" in clean:
        res["findings"].append(("MEDIUM", "Cleartext FTP service active"))
    if port == 23:
        res["findings"].append(("HIGH", "Insecure Telnet service active"))
    if port == 445:
        res["findings"].append(("INFO", "SMB exposed (verify SMBv1 & share ACLs)"))
    if port in (80, 8080) and not tls and "HTTP/" in clean:
        res["findings"].append(("LOW", "Unencrypted HTTP service active"))

    low_raw = clean.lower()
    if "http/" in low_raw:
        for l in lines:
            if l.lower().startswith(("server:", "x-powered-by:")):
                res["findings"].append(("INFO", f"Header leak -> {l}"))
        if tls and "strict-transport-security:" not in low_raw:
            res["findings"].append(("LOW", "Missing HSTS security header"))
        if "x-frame-options:" not in low_raw and "frame-ancestors" not in low_raw:
            res["findings"].append(("INFO", "Missing X-Frame-Options / CSP frame-ancestors"))
        if "x-content-type-options:" not in low_raw:
            res["findings"].append(("INFO", "Missing X-Content-Type-Options: nosniff"))
    return res


def scan_port(ip, fam, host, port, timeout, jitter, deep, stop_event):
    if stop_event.is_set():
        return None
    if jitter > 0:
        if stop_event.wait(random.uniform(0, jitter)):
            return None
    try:
        with socket.socket(fam, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) != 0:
                return None
    except OSError:
        return None
    if stop_event.is_set():
        return None
    return fingerprint(ip, fam, host, port, max(0.45, timeout * 1.2), deep)


def _probe_single_udp(ip, fam, port, pay, timeout, stop_event):
    if stop_event.is_set():
        return None
    try:
        with socket.socket(fam, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(pay, (ip, port))
            data, _ = s.recvfrom(2048)
            if data:
                try:
                    svc = socket.getservbyport(port, "udp")
                except OSError:
                    svc = "udp-service"
                raw_txt = data.decode("utf-8", "ignore").strip()
                clean = re.sub(r"[^\x20-\x7e]", ".", raw_txt)[:65]
                fnd = (
                    [("HIGH", "SNMPv2c 'public' community string enabled")]
                    if port == 161
                    else []
                )
                return {
                    "port": port,
                    "proto": "udp",
                    "state": "open",
                    "service": svc,
                    "product": "UDP Active",
                    "banner": clean or f"{len(data)} bytes received",
                    "full_banner": re.sub(r"[^\x20-\x7e\r\n]", ".", raw_txt)[:2000],
                    "title": "",
                    "tls": None,
                    "findings": fnd,
                }
    except Exception:
        return None
    return None


def export_html(fname, rep):
    rows = ""
    for p in rep["ports"]:
        tls = (
            f"<br><small style='color:#38bdf8'>TLS: {html.escape(p['tls']['tls_version'])} "
            f"({html.escape(p['tls']['cipher'])})</small>"
            if p.get("tls")
            else ""
        )
        title_h = (
            f"<br><small style='color:#f8fafc'>Title: {html.escape(p['title'])}</small>"
            if p.get("title")
            else ""
        )
        fnd = "".join(
            f"<div style='margin-top:4px'><span style='background:{'#dc2626' if s in ('CRITICAL','HIGH') else '#2563eb'};"
            f"color:#fff;padding:1px 6px;border-radius:4px;font-size:11px'>{html.escape(s)}</span> {html.escape(m)}</div>"
            for s, m in p.get("findings", [])
        )
        rows += (
            f"<tr><td><b>{p['port']}/{html.escape(p['proto'])}</b></td>"
            f"<td style='color:#4ade80'><b>OPEN</b></td><td>{html.escape(p['service'])}</td>"
            f"<td>{html.escape(p['product'] or '-')}</td>"
            f"<td><code>{html.escape(p['banner'][:100])}</code>{title_h}{tls}{fnd}</td></tr>"
        )
    report_html = (
        f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>DeepPyMap - {html.escape(rep['ip'])}</title>"
        f"<style>body{{font-family:system-ui;background:#0f172a;color:#e2e8f0;margin:40px}}"
        f"table{{width:100%;border-collapse:collapse;background:#1e293b}}"
        f"th,td{{padding:12px;text-align:left;border-bottom:1px solid #334155}}"
        f"th{{background:#0284c7;color:#fff}}</style></head><body>"
        f"<h1 style='color:#38bdf8'>DeepPyMap Report: {html.escape(rep['target'])} ({html.escape(rep['ip'])})</h1>"
        f"<p>OS: {html.escape(rep['os_guess'])} | Open: {len(rep['ports'])} | Time: {rep['duration_seconds']}s | {html.escape(rep['timestamp'])}</p>"
        f"<table><thead><tr><th>Port</th><th>State</th><th>Service</th><th>Product</th><th>Details</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )
    with open(fname, "w", encoding="utf-8") as f:
        f.write(report_html)


class DeepPyMapGUI:
    MODES = [
        ("1", "1 - Quick Triage (Top 20 Ports)"),
        ("2", "2 - Standard Audit (Ports 1-1024 + TLS/Banners)"),
        ("3", "3 - Full TCP Scan (All 65,535 Ports + Enum)"),
        ("A", "A - Scan Everything (65,535 TCP + UDP + Audit)"),
        ("4", "4 - Web & API Audit (23 Ports + Headers)"),
        ("5", "5 - Database & Infra Audit (32 Ports)"),
        ("6", "6 - Extended UDP Probe (10 Protocols)"),
        ("7", "7 - Low & Slow Stealth (Jitter + Randomized)"),
        ("9", "9 - Custom Port Range"),
    ]

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("DeepPyMap v6.1  •  Network & Service Recon Engine")
        self.root.geometry("1360x860")
        self.root.minsize(1060, 680)

        self.bg = "#0b1120"
        self.panel = "#162032"
        self.row_alt = "#1c283e"
        self.card = "#24324a"
        self.fg = "#f1f5f9"
        self.muted = "#94a3b8"
        self.accent = "#38bdf8"
        self.green = "#4ade80"
        self.yellow = "#facc15"
        self.red = "#f87171"

        self.font_size = 11
        self.root.configure(bg=self.bg)
        self.ui_queue = queue.Queue()
        self.stop_event = threading.Event()
        self.scanning = False

        self.sessions = {}
        self.active_session_key = None
        self.live_items = []
        self.live_findings_count = 0

        self.local_ip, self.gw, self.auto_cidr = detect_network()

        self._setup_styles()
        self._build_ui()
        self._render_inspector_welcome()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(80, self._poll_queue)

    def _on_close(self):
        self.stop_event.set()
        self.root.destroy()

    def _adjust_font(self, delta: int):
        self.font_size = max(9, min(16, self.font_size + delta))
        self._setup_styles()
        self.inspector_text.config(font=("Consolas", self.font_size))

    def _setup_styles(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass

        row_h = max(28, int(self.font_size * 2.8))
        style.configure("TFrame", background=self.bg)
        style.configure("Panel.TFrame", background=self.panel)
        style.configure("TLabel", background=self.panel, foreground=self.fg, font=("Segoe UI", self.font_size))
        style.configure("Header.TLabel", background=self.bg, foreground=self.accent, font=("Segoe UI", 15, "bold"))
        style.configure("Sub.TLabel", background=self.bg, foreground=self.muted, font=("Segoe UI", 10))

        style.configure(
            "Treeview",
            background=self.panel,
            foreground=self.fg,
            fieldbackground=self.panel,
            rowheight=row_h,
            borderwidth=0,
            font=("Consolas", self.font_size),
        )
        style.configure(
            "Treeview.Heading",
            background="#0284c7",
            foreground="#ffffff",
            font=("Segoe UI", self.font_size, "bold"),
            relief="flat",
            padding=(6, 6),
        )
        style.map("Treeview", background=[("selected", "#0369a1")], foreground=[("selected", "#ffffff")])

        style.configure(
            "Horizontal.TProgressbar",
            troughcolor=self.card,
            background=self.accent,
            bordercolor=self.card,
            lightcolor=self.accent,
            darkcolor=self.accent,
        )

    def _build_ui(self):
        # Top Header Bar
        top_bar = ttk.Frame(self.root)
        top_bar.pack(fill="x", padx=18, pady=(12, 6))

        ttk.Label(top_bar, text="DeepPyMap v6.1", style="Header.TLabel").pack(side="left")

        # Font Zoom Buttons
        zoom_frame = ttk.Frame(top_bar)
        zoom_frame.pack(side="right", padx=(12, 0))
        tk.Button(
            zoom_frame,
            text="A-",
            command=lambda: self._adjust_font(-1),
            bg=self.card,
            fg=self.fg,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=7,
            pady=2,
            cursor="hand2",
        ).pack(side="left", padx=2)
        tk.Button(
            zoom_frame,
            text="A+",
            command=lambda: self._adjust_font(1),
            bg=self.card,
            fg=self.fg,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=7,
            pady=2,
            cursor="hand2",
        ).pack(side="left", padx=2)

        priv_txt = "ROOT (ICMP + ARP + TCP/UDP)" if IS_ROOT else "USER (ARP + TCP/UDP)"
        net_info = (
            f"Host: {self.local_ip or '?'}   |   Gateway: {self.gw or '?'}   |   "
            f"Subnet: {self.auto_cidr or '?'}   |   {priv_txt}"
        )
        ttk.Label(top_bar, text=net_info, style="Sub.TLabel").pack(side="right", pady=4)

        # Control Panel
        ctrl = ttk.Frame(self.root, style="Panel.TFrame", padding=12)
        ctrl.pack(fill="x", padx=18, pady=6)

        ttk.Label(ctrl, text="Target(s) (IP / List / CIDR):").grid(row=0, column=0, sticky="w", padx=(0, 8), pady=4)
        self.target_var = tk.StringVar(value="")
        self.target_entry = tk.Entry(
            ctrl,
            textvariable=self.target_var,
            width=30,
            bg=self.card,
            fg=self.fg,
            insertbackground=self.fg,
            relief="flat",
            font=("Consolas", 11),
        )
        self.target_entry.grid(row=0, column=1, sticky="we", padx=(0, 6), pady=4, ipady=5)
        self.target_entry.bind("<Return>", lambda _e: self.start_scan())

        tk.Button(
            ctrl,
            text="Fill Gateway",
            command=self._fill_gateway,
            bg=self.card,
            fg=self.accent,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=4,
            cursor="hand2",
        ).grid(row=0, column=2, padx=(0, 14), pady=4)

        ttk.Label(ctrl, text="Scan Mode:").grid(row=0, column=3, sticky="w", padx=(0, 8), pady=4)
        self.mode_var = tk.StringVar(value=self.MODES[0][1])
        self.mode_combo = ttk.Combobox(
            ctrl,
            textvariable=self.mode_var,
            values=[m[1] for m in self.MODES],
            state="readonly",
            width=38,
            font=("Segoe UI", 10),
        )
        self.mode_combo.grid(row=0, column=4, columnspan=3, sticky="we", padx=(0, 10), pady=4, ipady=2)
        self.mode_combo.bind("<<ComboboxSelected>>", self._on_mode_change)

        ttk.Label(ctrl, text="Custom Ports (Mode 9):").grid(row=1, column=0, sticky="w", padx=(0, 8), pady=4)
        self.ports_var = tk.StringVar(value="")
        self.ports_entry = tk.Entry(
            ctrl,
            textvariable=self.ports_var,
            width=30,
            bg=self.card,
            fg=self.fg,
            insertbackground=self.fg,
            relief="flat",
            font=("Consolas", 11),
        )
        self.ports_entry.grid(row=1, column=1, columnspan=2, sticky="we", padx=(0, 14), pady=4, ipady=5)

        ttk.Label(ctrl, text="Threads:").grid(row=1, column=3, sticky="w", padx=(0, 8), pady=4)
        self.threads_var = tk.StringVar(value="")
        tk.Entry(
            ctrl,
            textvariable=self.threads_var,
            width=8,
            bg=self.card,
            fg=self.fg,
            insertbackground=self.fg,
            relief="flat",
            font=("Consolas", 11),
        ).grid(row=1, column=4, sticky="w", padx=(0, 12), pady=4, ipady=5)

        ttk.Label(ctrl, text="Timeout (s):").grid(row=1, column=5, sticky="w", padx=(0, 8), pady=4)
        self.timeout_var = tk.StringVar(value="")
        tk.Entry(
            ctrl,
            textvariable=self.timeout_var,
            width=8,
            bg=self.card,
            fg=self.fg,
            insertbackground=self.fg,
            relief="flat",
            font=("Consolas", 11),
        ).grid(row=1, column=6, sticky="w", padx=(0, 10), pady=4, ipady=5)

        btn_frame = ttk.Frame(ctrl, style="Panel.TFrame")
        btn_frame.grid(row=0, column=7, rowspan=2, sticky="e", padx=(10, 0))

        self.start_btn = tk.Button(
            btn_frame,
            text="▶ Start Scan",
            command=self.start_scan,
            bg="#0284c7",
            fg="#ffffff",
            activebackground="#0369a1",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 10, "bold"),
            padx=16,
            pady=6,
            cursor="hand2",
        )
        self.start_btn.pack(side="top", fill="x", pady=(0, 5))

        sub_btns = ttk.Frame(btn_frame, style="Panel.TFrame")
        sub_btns.pack(side="top", fill="x")

        self.sweep_btn = tk.Button(
            sub_btns,
            text="Subnet Sweep",
            command=self.start_subnet_sweep,
            bg=self.card,
            fg=self.green,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=4,
            cursor="hand2",
        )
        self.sweep_btn.pack(side="left", padx=(0, 5))

        self.stop_btn = tk.Button(
            sub_btns,
            text="■ Stop",
            command=self.stop_scan,
            state="disabled",
            bg=self.card,
            fg=self.red,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=4,
            cursor="hand2",
        )
        self.stop_btn.pack(side="left")

        ctrl.columnconfigure(1, weight=1)
        ctrl.columnconfigure(4, weight=1)

        # Summary & Filter Bar
        stats = ttk.Frame(self.root)
        stats.pack(fill="x", padx=18, pady=(4, 6))

        self.os_lbl = tk.Label(stats, text="OS: —", bg=self.card, fg=self.accent, font=("Segoe UI", 10, "bold"), padx=12, pady=6)
        self.os_lbl.pack(side="left", padx=(0, 8))

        self.open_lbl = tk.Label(stats, text="Open: 0", bg=self.card, fg=self.green, font=("Segoe UI", 10, "bold"), padx=12, pady=6)
        self.open_lbl.pack(side="left", padx=(0, 8))

        self.find_lbl = tk.Label(stats, text="Findings: 0", bg=self.card, fg=self.yellow, font=("Segoe UI", 10, "bold"), padx=12, pady=6)
        self.find_lbl.pack(side="left", padx=(0, 8))

        self.time_lbl = tk.Label(stats, text="Time: 0.00s", bg=self.card, fg=self.fg, font=("Segoe UI", 10), padx=12, pady=6)
        self.time_lbl.pack(side="left", padx=(0, 14))

        tk.Label(stats, text="Filter:", bg=self.bg, fg=self.muted, font=("Segoe UI", 10)).pack(side="left", padx=(0, 4))
        self.filter_var = tk.StringVar(value="")
        self.filter_var.trace_add("write", lambda *_args: self._apply_filter())
        tk.Entry(
            stats,
            textvariable=self.filter_var,
            width=22,
            bg=self.card,
            fg=self.fg,
            insertbackground=self.fg,
            relief="flat",
            font=("Consolas", 10),
        ).pack(side="left", ipady=5)

        tk.Button(
            stats,
            text="Clear All",
            command=self.clear_results,
            bg=self.card,
            fg=self.muted,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=5,
            cursor="hand2",
        ).pack(side="right", padx=(6, 0))

        self.export_html_btn = tk.Button(
            stats,
            text="Export HTML",
            command=lambda: self.export_report("html"),
            state="disabled",
            bg=self.card,
            fg=self.accent,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=5,
            cursor="hand2",
        )
        self.export_html_btn.pack(side="right", padx=(6, 0))

        self.export_json_btn = tk.Button(
            stats,
            text="Export JSON",
            command=lambda: self.export_report("json"),
            state="disabled",
            bg=self.card,
            fg=self.accent,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=5,
            cursor="hand2",
        )
        self.export_json_btn.pack(side="right", padx=(6, 0))

        self.diff_btn = tk.Button(
            stats,
            text="Compare Baseline",
            command=self.compare_baseline,
            state="disabled",
            bg=self.card,
            fg=self.yellow,
            activebackground="#334155",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=5,
            cursor="hand2",
        )
        self.diff_btn.pack(side="right")

        # Main Split Workspace: Left Session Sidebar + Right Paned Results & Live Inspector
        workspace = ttk.Frame(self.root)
        workspace.pack(fill="both", expand=True, padx=18, pady=4)

        sidebar = ttk.Frame(workspace, style="Panel.TFrame", width=230)
        sidebar.pack(side="left", fill="y", padx=(0, 12))
        sidebar.pack_propagate(False)

        tk.Label(
            sidebar,
            text="SCANNED HOSTS",
            bg=self.panel,
            fg=self.accent,
            font=("Segoe UI", 10, "bold"),
            anchor="w",
            padx=12,
            pady=9,
        ).pack(fill="x")

        self.session_tree = ttk.Treeview(sidebar, columns=("host", "open"), show="headings")
        self.session_tree.heading("host", text="TARGET")
        self.session_tree.heading("open", text="OPEN")
        self.session_tree.column("host", width=160, anchor="w")
        self.session_tree.column("open", width=60, anchor="center", stretch=False)
        self.session_tree.pack(fill="both", expand=True)
        self.session_tree.bind("<<TreeviewSelect>>", self._on_session_select)

        # Vertical PanedWindow: Top Tabs (Results) + Bottom Live Inspector Drawer
        right_pane = tk.PanedWindow(
            workspace,
            orient="vertical",
            bg=self.bg,
            sashwidth=6,
            sashrelief="flat",
            bd=0,
        )
        right_pane.pack(side="left", fill="both", expand=True)

        nb_style = ttk.Style()
        nb_style.configure("TNotebook", background=self.bg, borderwidth=0)
        nb_style.configure("TNotebook.Tab", background=self.card, foreground=self.fg, padding=(14, 7), font=("Segoe UI", 10, "bold"))
        nb_style.map("TNotebook.Tab", background=[("selected", "#0284c7")], foreground=[("selected", "#ffffff")])

        self.notebook = ttk.Notebook(right_pane)
        right_pane.add(self.notebook, minsize=280, stretch="always")

        # Tab 1: Discovered Ports & Services
        ports_tab = ttk.Frame(self.notebook, style="Panel.TFrame")
        self.notebook.add(ports_tab, text="Open Ports & Services")

        cols = ("port", "state", "service", "product", "tls_title", "banner")
        self.tree = ttk.Treeview(ports_tab, columns=cols, show="headings")
        self.tree.heading("port", text="PORT / PROTO")
        self.tree.heading("state", text="STATE")
        self.tree.heading("service", text="SERVICE")
        self.tree.heading("product", text="PRODUCT / VERSION")
        self.tree.heading("tls_title", text="TLS / WEB TITLE")
        self.tree.heading("banner", text="BANNER SUMMARY")

        self.tree.column("port", width=120, anchor="center", stretch=False)
        self.tree.column("state", width=85, anchor="center", stretch=False)
        self.tree.column("service", width=125, anchor="w", stretch=False)
        self.tree.column("product", width=190, anchor="w", stretch=False)
        self.tree.column("tls_title", width=250, anchor="w")
        self.tree.column("banner", width=420, anchor="w")

        self.tree.tag_configure("odd", background=self.row_alt)
        self.tree.tag_configure("even", background=self.panel)
        self.tree.tag_configure("alert", background="#3b1822", foreground="#fecaca")
        self.tree.tag_configure("udp", foreground="#e879f9")

        vsb = ttk.Scrollbar(ports_tab, orient="vertical", command=self.tree.yview)
        hsb = ttk.Scrollbar(ports_tab, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        vsb.pack(side="right", fill="y")
        hsb.pack(side="bottom", fill="x")
        self.tree.pack(side="left", fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self._on_port_select)

        # Tab 2: Security Findings & Audit
        find_tab = ttk.Frame(self.notebook, style="Panel.TFrame")
        self.notebook.add(find_tab, text="Security Findings")

        f_cols = ("severity", "port", "description")
        self.find_tree = ttk.Treeview(find_tab, columns=f_cols, show="headings")
        self.find_tree.heading("severity", text="SEVERITY")
        self.find_tree.heading("port", text="PORT")
        self.find_tree.heading("description", text="FINDING / EXPOSURE DETAILS")

        self.find_tree.column("severity", width=120, anchor="center", stretch=False)
        self.find_tree.column("port", width=110, anchor="center", stretch=False)
        self.find_tree.column("description", width=820, anchor="w")

        self.find_tree.tag_configure("CRITICAL", background="#451a24", foreground="#fca5a5")
        self.find_tree.tag_configure("HIGH", foreground="#fb923c")
        self.find_tree.tag_configure("MEDIUM", foreground="#facc15")
        self.find_tree.tag_configure("LOW", foreground="#38bdf8")
        self.find_tree.tag_configure("INFO", foreground="#cbd5e1")

        f_vsb = ttk.Scrollbar(find_tab, orient="vertical", command=self.find_tree.yview)
        f_hsb = ttk.Scrollbar(find_tab, orient="horizontal", command=self.find_tree.xview)
        self.find_tree.configure(yscrollcommand=f_vsb.set, xscrollcommand=f_hsb.set)
        f_vsb.pack(side="right", fill="y")
        f_hsb.pack(side="bottom", fill="x")
        self.find_tree.pack(side="left", fill="both", expand=True)
        self.find_tree.bind("<<TreeviewSelect>>", self._on_finding_select)

        # Tab 3: Subnet Hosts
        hosts_tab = ttk.Frame(self.notebook, style="Panel.TFrame")
        self.notebook.add(hosts_tab, text="Subnet Hosts")

        host_actions = ttk.Frame(hosts_tab, style="Panel.TFrame", padding=8)
        host_actions.pack(fill="x")
        tk.Button(
            host_actions,
            text="▶ Scan All Discovered Hosts",
            command=self._scan_all_discovered,
            bg="#0284c7",
            fg="#ffffff",
            activebackground="#0369a1",
            activeforeground="#ffffff",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=5,
            cursor="hand2",
        ).pack(side="left")
        tk.Label(
            host_actions,
            text="  Click a host to inspect details, or double-click to load it as the active target.",
            bg=self.panel,
            fg=self.muted,
            font=("Segoe UI", 10),
        ).pack(side="left")

        h_cols = ("ip", "method", "mac", "vendor", "hostname")
        self.host_tree = ttk.Treeview(hosts_tab, columns=h_cols, show="headings")
        self.host_tree.heading("ip", text="IP ADDRESS")
        self.host_tree.heading("method", text="DISCOVERY")
        self.host_tree.heading("mac", text="MAC ADDRESS")
        self.host_tree.heading("vendor", text="HARDWARE VENDOR")
        self.host_tree.heading("hostname", text="REVERSE DNS HOSTNAME")

        self.host_tree.column("ip", width=165, anchor="w", stretch=False)
        self.host_tree.column("method", width=130, anchor="center", stretch=False)
        self.host_tree.column("mac", width=175, anchor="center", stretch=False)
        self.host_tree.column("vendor", width=190, anchor="w", stretch=False)
        self.host_tree.column("hostname", width=360, anchor="w")
        self.host_tree.bind("<Double-1>", self._select_discovered_host)
        self.host_tree.bind("<<TreeviewSelect>>", self._on_host_select)

        h_vsb = ttk.Scrollbar(hosts_tab, orient="vertical", command=self.host_tree.yview)
        h_hsb = ttk.Scrollbar(hosts_tab, orient="horizontal", command=self.host_tree.xview)
        self.host_tree.configure(yscrollcommand=h_vsb.set, xscrollcommand=h_hsb.set)
        h_vsb.pack(side="right", fill="y")
        h_hsb.pack(side="bottom", fill="x")
        self.host_tree.pack(side="left", fill="both", expand=True)

        # Tab 4: Baseline Diff
        diff_tab = ttk.Frame(self.notebook, style="Panel.TFrame")
        self.notebook.add(diff_tab, text="Baseline Diff")

        d_cols = ("status", "port", "detail")
        self.diff_tree = ttk.Treeview(diff_tab, columns=d_cols, show="headings")
        self.diff_tree.heading("status", text="CHANGE")
        self.diff_tree.heading("port", text="PORT / PROTO")
        self.diff_tree.heading("detail", text="COMPARISON DETAILS")

        self.diff_tree.column("status", width=140, anchor="center", stretch=False)
        self.diff_tree.column("port", width=130, anchor="center", stretch=False)
        self.diff_tree.column("detail", width=740, anchor="w")

        self.diff_tree.tag_configure("NEW", foreground="#f87171")
        self.diff_tree.tag_configure("CLOSED", foreground="#4ade80")
        self.diff_tree.tag_configure("CHANGED", foreground="#facc15")
        self.diff_tree.tag_configure("UNCHANGED", foreground="#94a3b8")

        d_vsb = ttk.Scrollbar(diff_tab, orient="vertical", command=self.diff_tree.yview)
        self.diff_tree.configure(yscrollcommand=d_vsb.set)
        d_vsb.pack(side="right", fill="y")
        self.diff_tree.pack(side="left", fill="both", expand=True)

        # Bottom Live Details Inspector Drawer
        inspector_frame = ttk.Frame(right_pane, style="Panel.TFrame")
        right_pane.add(inspector_frame, minsize=170)

        insp_hdr = ttk.Frame(inspector_frame, style="Panel.TFrame")
        insp_hdr.pack(fill="x", padx=10, pady=(6, 2))
        tk.Label(
            insp_hdr,
            text="LIVE SERVICE & BANNER INSPECTOR",
            bg=self.panel,
            fg=self.accent,
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left")

        tk.Button(
            insp_hdr,
            text="Copy Details",
            command=self._copy_inspector,
            bg=self.card,
            fg=self.fg,
            relief="flat",
            font=("Segoe UI", 8, "bold"),
            padx=8,
            pady=2,
            cursor="hand2",
        ).pack(side="right")

        insp_body = ttk.Frame(inspector_frame, style="Panel.TFrame")
        insp_body.pack(fill="both", expand=True, padx=10, pady=(2, 8))

        self.inspector_text = tk.Text(
            insp_body,
            height=9,
            bg="#0d1526",
            fg=self.fg,
            font=("Consolas", self.font_size),
            wrap="word",
            padx=12,
            pady=10,
            relief="flat",
            state="disabled",
        )
        i_vsb = ttk.Scrollbar(insp_body, orient="vertical", command=self.inspector_text.yview)
        self.inspector_text.configure(yscrollcommand=i_vsb.set)
        i_vsb.pack(side="right", fill="y")
        self.inspector_text.pack(side="left", fill="both", expand=True)

        self.inspector_text.tag_configure("key", foreground="#38bdf8", font=("Consolas", self.font_size, "bold"))
        self.inspector_text.tag_configure("crit", foreground="#f87171", font=("Consolas", self.font_size, "bold"))
        self.inspector_text.tag_configure("warn", foreground="#facc15", font=("Consolas", self.font_size, "bold"))
        self.inspector_text.tag_configure("good", foreground="#4ade80", font=("Consolas", self.font_size, "bold"))
        self.inspector_text.tag_configure("dim", foreground="#94a3b8")

        # Bottom Progress & Status Bar
        bottom = ttk.Frame(self.root)
        bottom.pack(fill="x", padx=18, pady=(4, 12))

        self.progress = ttk.Progressbar(bottom, mode="determinate", maximum=100)
        self.progress.pack(fill="x", pady=(0, 4))

        self.status_var = tk.StringVar(value="Ready. Enter target IP(s)/hostname(s) or run Subnet Sweep.")
        ttk.Label(bottom, textvariable=self.status_var, style="Sub.TLabel").pack(side="left")

    def _set_inspector_lines(self, segments):
        self.inspector_text.config(state="normal")
        self.inspector_text.delete("1.0", "end")
        for text, tag in segments:
            if tag:
                self.inspector_text.insert("end", text, tag)
            else:
                self.inspector_text.insert("end", text)
        self.inspector_text.config(state="disabled")

    def _render_inspector_welcome(self):
        self._set_inspector_lines([
            ("Select any row in ", "dim"),
            ("Open Ports & Services", "key"),
            (", ", "dim"),
            ("Security Findings", "key"),
            (", or ", "dim"),
            ("Subnet Hosts", "key"),
            (" to inspect full TLS certificates, HTTP headers, security alerts, and raw service banners here.\n", "dim"),
            ("Tip: Use ", "dim"),
            ("A- / A+", "key"),
            (" in the top-right corner to adjust table and inspector text size.", "dim"),
        ])

    def _copy_inspector(self):
        content = self.inspector_text.get("1.0", "end").strip()
        if content:
            self.root.clipboard_clear()
            self.root.clipboard_append(content)
            self.status_var.set("Copied inspector details to clipboard.")

    def _render_port_in_inspector(self, item: dict):
        segs = [
            ("Port / Protocol : ", "key"),
            (f"{item['port']}/{item['proto'].upper()} (OPEN)\n", "good"),
            ("Service         : ", "key"),
            (f"{item['service'] or 'unknown'}\n", None),
            ("Product Version : ", "key"),
            (f"{item['product'] or 'Not identified'}\n", None),
        ]
        if item.get("title"):
            segs.extend([("Web Page Title  : ", "key"), (f"{item['title']}\n", None)])
        if item.get("tls"):
            t = item["tls"]
            segs.extend([
                ("TLS Security    : ", "key"),
                (f"{t['tls_version']}  •  Cipher: {t['cipher']}\n", None),
                ("Certificate CN  : ", "key"),
                (f"{t['cn'] or 'N/A'}  (Issuer: {t.get('issuer') or 'N/A'}  •  Expires: {t.get('not_after') or 'N/A'})\n", None),
            ])
        if item.get("findings"):
            segs.append(("\nSecurity Findings:\n", "key"))
            for sev, desc in item["findings"]:
                tag = "crit" if sev in ("CRITICAL", "HIGH") else ("warn" if sev == "MEDIUM" else "key")
                segs.append((f"  [{sev}] ", tag))
                segs.append((f"{desc}\n", None))

        segs.append(("\nFull Raw Banner / Headers:\n", "key"))
        segs.append(("-" * 65 + "\n", "dim"))
        segs.append((item.get("full_banner") or item.get("banner") or "(No banner data captured)", None))
        self._set_inspector_lines(segs)

    def _on_port_select(self, _event=None):
        sel = self.tree.selection()
        if not sel:
            return
        vals = self.tree.item(sel[0], "values")
        if not vals:
            return
        port_proto = vals[0]
        match = next(
            (r for r in self.live_items if f"{r['port']}/{r['proto'].upper()}" == port_proto),
            None,
        )
        if match:
            self._render_port_in_inspector(match)

    def _on_finding_select(self, _event=None):
        sel = self.find_tree.selection()
        if not sel:
            return
        vals = self.find_tree.item(sel[0], "values")
        if not vals:
            return
        port_lbl = vals[1].upper()
        match = next(
            (r for r in self.live_items if f"{r['port']}/{r['proto'].upper()}" == port_lbl),
            None,
        )
        if match:
            self._render_port_in_inspector(match)

    def _on_host_select(self, _event=None):
        sel = self.host_tree.selection()
        if not sel:
            return
        vals = self.host_tree.item(sel[0], "values")
        if vals:
            self._set_inspector_lines([
                ("Discovered LAN Host : ", "key"),
                (f"{vals[0]}\n", "good"),
                ("Discovery Method    : ", "key"),
                (f"{vals[1]}\n", None),
                ("MAC Address         : ", "key"),
                (f"{vals[2]}\n", None),
                ("Hardware Vendor     : ", "key"),
                (f"{vals[3]}\n", None),
                ("Reverse DNS         : ", "key"),
                (f"{vals[4]}\n\n", None),
                ("Double-click this row to set it as your active scan target.", "dim"),
            ])

    def _fill_gateway(self):
        if self.gw:
            self.target_var.set(self.gw)
        elif self.auto_cidr:
            self.target_var.set(self.auto_cidr)
        else:
            self.target_var.set("127.0.0.1")

    def _on_mode_change(self, _event=None):
        if self._selected_mode_code() == "9":
            self.ports_entry.focus_set()

    def _selected_mode_code(self) -> str:
        val = self.mode_var.get()
        for code, label in self.MODES:
            if label == val:
                return code.lower()
        return "1"

    def _select_discovered_host(self, _event=None):
        sel = self.host_tree.selection()
        if not sel:
            return
        vals = self.host_tree.item(sel[0], "values")
        if vals:
            self.target_var.set(vals[0])
            self.notebook.select(0)
            self.status_var.set(f"Selected target {vals[0]}. Choose a scan mode and click Start Scan.")

    def _scan_all_discovered(self):
        if self.scanning:
            return
        ips = [self.host_tree.item(row, "values")[0] for row in self.host_tree.get_children()]
        if not ips:
            messagebox.showinfo("No Hosts", "Run a Subnet Sweep first to discover LAN hosts.")
            return
        self.target_var.set(", ".join(ips))
        self.start_scan()

    def _on_session_select(self, _event=None):
        if self.scanning:
            return
        sel = self.session_tree.selection()
        if not sel:
            return
        key = sel[0]
        if key in self.sessions:
            self.active_session_key = key
            self._render_session(key)

    def _render_session(self, key: str):
        sess = self.sessions[key]
        rep = sess["report"]
        self.live_items = list(sess["full_items"])
        self.os_lbl.config(text=f"OS: {rep['os_guess']} [{sess['os_conf']}]")
        self.open_lbl.config(text=f"Open: {len(rep['ports'])}")
        self.time_lbl.config(text=f"Time: {rep['duration_seconds']:.2f}s")
        self._apply_filter()
        if self.live_items:
            self._render_port_in_inspector(self.live_items[0])
        has_ports = bool(rep["ports"])
        self.export_json_btn.config(state="normal" if has_ports else "disabled")
        self.export_html_btn.config(state="normal" if has_ports else "disabled")
        self.diff_btn.config(state="normal" if has_ports else "disabled")

    def _apply_filter(self):
        q = self.filter_var.get().strip().lower()
        for r in self.tree.get_children():
            self.tree.delete(r)
        for r in self.find_tree.get_children():
            self.find_tree.delete(r)

        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        all_f = []

        for idx, item in enumerate(self.live_items):
            blob = (
                f"{item['port']} {item['proto']} {item['service']} "
                f"{item['product']} {item['title']} {item['banner']}"
            ).lower()
            if not q or q in blob:
                self._insert_port_row(item, idx)
            for sev, desc in item.get("findings", []):
                f_blob = f"{sev} {item['port']}/{item['proto']} {desc}".lower()
                if not q or q in f_blob:
                    all_f.append((sev_order.get(sev, 9), sev, f"{item['port']}/{item['proto']}", desc))

        all_f.sort(key=lambda x: (x[0], x[2]))
        for _, sev, plbl, desc in all_f:
            self.find_tree.insert("", "end", values=(sev, plbl, desc), tags=(sev,))
        self.find_lbl.config(text=f"Findings: {len(all_f)}")

    def clear_results(self):
        if self.scanning:
            return
        for item in self.tree.get_children():
            self.tree.delete(item)
        for item in self.find_tree.get_children():
            self.find_tree.delete(item)
        for item in self.diff_tree.get_children():
            self.diff_tree.delete(item)
        for item in self.session_tree.get_children():
            self.session_tree.delete(item)
        self.sessions.clear()
        self.active_session_key = None
        self.live_items.clear()
        self.live_findings_count = 0
        self.progress["value"] = 0
        self.os_lbl.config(text="OS: —")
        self.open_lbl.config(text="Open: 0")
        self.find_lbl.config(text="Findings: 0")
        self.time_lbl.config(text="Time: 0.00s")
        self.export_json_btn.config(state="disabled")
        self.export_html_btn.config(state="disabled")
        self.diff_btn.config(state="disabled")
        self._render_inspector_welcome()
        self.status_var.set("Cleared all sessions.")

    def _set_running_state(self, running: bool):
        self.scanning = running
        self.start_btn.config(state="disabled" if running else "normal")
        self.sweep_btn.config(state="disabled" if running else "normal")
        self.stop_btn.config(state="normal" if running else "disabled")
        if running:
            self.export_json_btn.config(state="disabled")
            self.export_html_btn.config(state="disabled")
            self.diff_btn.config(state="disabled")

    def stop_scan(self):
        if self.scanning:
            self.stop_event.set()
            self.stop_btn.config(state="disabled")
            self.status_var.set("Cancelling remaining tasks...")

    def start_subnet_sweep(self):
        if self.scanning:
            return
        raw = self.target_var.get().strip()
        cidr = raw if "/" in raw else self.auto_cidr
        if not cidr:
            messagebox.showwarning("Subnet Sweep", "Enter an IPv4 CIDR block (e.g., 192.168.1.0/24).")
            return

        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            messagebox.showerror("Invalid CIDR", f"'{cidr}' is not a valid IPv4 CIDR network.")
            return

        if net.version != 4 or net.num_addresses > 1026:
            messagebox.showwarning("CIDR Limit", "Subnet sweep supports IPv4 networks up to /22 (1024 hosts).")
            return

        for item in self.host_tree.get_children():
            self.host_tree.delete(item)

        self.notebook.select(2)
        self.stop_event.clear()
        self._set_running_state(True)
        self.progress["value"] = 0
        self.status_var.set(f"Sweeping subnet {net}...")

        threading.Thread(target=self._worker_subnet, args=(net,), daemon=True).start()

    def _worker_subnet(self, net):
        t0 = datetime.now()
        hosts = [str(ip) for ip in net.hosts()]
        probes = [80, 443, 22, 445, 135, 3389, 8080, 53, 21, 23, 5000, 8443]
        live = []
        checked = 0

        def chk(ip_s):
            if self.stop_event.is_set():
                return None
            for p in probes:
                if self.stop_event.is_set():
                    return None
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                        s.settimeout(0.22)
                        if s.connect_ex((ip_s, p)) == 0:
                            return ip_s, f"{p}/tcp"
                except OSError:
                    pass
            if icmp_ping(ip_s, 0.35):
                return ip_s, "ICMP Echo"
            return None

        ex = ThreadPoolExecutor(max_workers=safe_workers(200, min_floor=32))
        try:
            futs = [ex.submit(chk, h) for h in hosts]
            for f in as_completed(futs):
                if self.stop_event.is_set():
                    for pending in futs:
                        pending.cancel()
                    break
                checked += 1
                r = f.result()
                if r:
                    ip_f, method = r
                    rdns = fast_rdns(ip_f, 0.3)
                    live.append((ip_f, method, rdns))
                if checked % 16 == 0 or checked == len(hosts):
                    pct = (checked / max(1, len(hosts))) * 100
                    self.ui_queue.put(("progress", pct, f"Sweeping {net}: {checked}/{len(hosts)} hosts • Alive: {len(live)}"))
        finally:
            ex.shutdown(wait=False, cancel_futures=True)

        arp_map = read_arp_table()
        seen = {x[0] for x in live}
        for ip_a in arp_map:
            try:
                addr_obj = ipaddress.ip_address(ip_a)
                if addr_obj.version == 4 and addr_obj in net and ip_a not in seen:
                    live.append((ip_a, "ARP Cache", "-"))
            except ValueError:
                pass

        live.sort(key=lambda x: ipaddress.ip_address(x[0]))
        el = (datetime.now() - t0).total_seconds()
        self.ui_queue.put(("subnet_done", live, arp_map, el))

    def start_scan(self):
        if self.scanning:
            return

        raw_targets = self.target_var.get().strip()
        if not raw_targets:
            messagebox.showwarning("Target Required", "Enter one or more target IPs/hostnames (comma-separated) or a CIDR block.")
            return
        if "/" in raw_targets and "," not in raw_targets:
            self.start_subnet_sweep()
            return

        targets = [t.strip() for t in raw_targets.split(",") if t.strip() and "/" not in t]
        if not targets:
            messagebox.showwarning("Invalid Target", "Provide valid hostnames or IP addresses.")
            return

        mode_ch = self._selected_mode_code()
        custom_ports = None
        if mode_ch == "9":
            custom_ports = parse_ports(self.ports_var.get())
            if not custom_ports:
                messagebox.showwarning("Custom Ports", "Enter valid ports or ranges (e.g., 22,80,443,8000-8100).")
                return

        override_threads = None
        if self.threads_var.get().strip():
            try:
                override_threads = max(1, int(self.threads_var.get().strip()))
            except ValueError:
                messagebox.showerror("Invalid Threads", "Threads must be a positive integer.")
                return

        override_timeout = None
        if self.timeout_var.get().strip():
            try:
                override_timeout = max(0.05, float(self.timeout_var.get().strip()))
            except ValueError:
                messagebox.showerror("Invalid Timeout", "Timeout must be a positive number.")
                return

        self.notebook.select(0)
        self.stop_event.clear()
        self._set_running_state(True)

        threading.Thread(
            target=self._worker_multi_scan,
            args=(targets, mode_ch, custom_ports, override_threads, override_timeout),
            daemon=True,
        ).start()

    def _run_udp_pool(self, tip, fam, timeout, found_items, prefix_lbl):
        ex = ThreadPoolExecutor(max_workers=len(UDP_PROBES))
        try:
            futs = [
                ex.submit(_probe_single_udp, tip, fam, p, pay, timeout, self.stop_event)
                for p, pay in UDP_PROBES.items()
            ]
            done = 0
            for f in as_completed(futs):
                if self.stop_event.is_set():
                    for pending in futs:
                        pending.cancel()
                    break
                done += 1
                item = f.result()
                if item:
                    found_items.append(item)
                    self.ui_queue.put(("port_found", item))
                self.ui_queue.put(("progress", (done / len(UDP_PROBES)) * 100, f"{prefix_lbl} UDP probe: {done}/{len(UDP_PROBES)}"))
        finally:
            ex.shutdown(wait=False, cancel_futures=True)

    def _worker_multi_scan(self, targets, mode_ch, custom_ports, override_threads, override_timeout):
        total_targets = len(targets)
        for idx, target in enumerate(targets, 1):
            if self.stop_event.is_set():
                break

            prefix_lbl = f"[{idx}/{total_targets}] {target}:" if total_targets > 1 else f"{target}:"
            self.ui_queue.put(("host_start", target, prefix_lbl))

            try:
                tip, fam = resolve_target(target)
            except Exception as exc:
                self.ui_queue.put(("host_error", f"Could not resolve '{target}': {exc}"))
                continue

            t0 = datetime.now()
            found_items = []

            if mode_ch == "6":
                self.ui_queue.put(("progress", 5, f"{prefix_lbl} Probing 10 UDP services on {tip}..."))
                self._run_udp_pool(tip, fam, override_timeout or 1.2, found_items, prefix_lbl)
                os_g, os_conf = "UDP Probe Only", "N/A"
            else:
                deep, jitter = True, 0.0
                if mode_ch == "a":
                    ports, threads, to = list(range(1, 65536)), 450, 0.5
                elif mode_ch == "1":
                    ports, threads, to, deep = QUICK_PORTS, 50, 0.5, False
                elif mode_ch == "2":
                    ports, threads, to = list(range(1, 1025)), 200, 0.5
                elif mode_ch == "3":
                    ports, threads, to = list(range(1, 65536)), 400, 0.5
                elif mode_ch == "4":
                    ports, threads, to = WEB_PORTS, 35, 0.8
                elif mode_ch == "5":
                    ports, threads, to = DB_PORTS, 40, 0.8
                elif mode_ch == "7":
                    ports = list(QUICK_PORTS)
                    random.shuffle(ports)
                    threads, to, jitter = 5, 1.5, 0.4
                elif mode_ch == "9":
                    ports, threads, to = custom_ports, 200, 0.6
                else:
                    ports, threads, to = QUICK_PORTS, 50, 0.5

                if override_threads:
                    threads = override_threads
                if override_timeout:
                    to = override_timeout

                tot = len(ports)
                done = 0
                self.ui_queue.put(("progress", 0, f"{prefix_lbl} Scanning {tot} TCP ports ({tip})..."))

                ex = ThreadPoolExecutor(max_workers=safe_workers(threads))
                try:
                    futs = [
                        ex.submit(scan_port, tip, fam, target, p, to, jitter, deep, self.stop_event)
                        for p in ports
                    ]
                    for f in as_completed(futs):
                        if self.stop_event.is_set():
                            for pending in futs:
                                pending.cancel()
                            break
                        done += 1
                        item = f.result()
                        if item:
                            found_items.append(item)
                            self.ui_queue.put(("port_found", item))
                        if done % 50 == 0 or done == tot:
                            el_now = max(0.01, (datetime.now() - t0).total_seconds())
                            rate = int(done / el_now)
                            pct = (done / tot) * 100
                            self.ui_queue.put(
                                ("progress", pct, f"{prefix_lbl} TCP {done}/{tot} ({pct:.1f}%) • {rate} p/s • Open: {len(found_items)}")
                            )
                finally:
                    ex.shutdown(wait=False, cancel_futures=True)

                if mode_ch == "a" and not self.stop_event.is_set():
                    self.ui_queue.put(("progress", 99, f"{prefix_lbl} Running UDP probes on {tip}..."))
                    self._run_udp_pool(tip, fam, 1.2, found_items, prefix_lbl)

                found_items.sort(key=lambda x: (x["proto"], x["port"]))
                os_g, os_conf = guess_os(
                    [x["banner"] for x in found_items],
                    [x["port"] for x in found_items if x["proto"] == "tcp"],
                )

            el = (datetime.now() - t0).total_seconds()
            export_ports = [{k: v for k, v in item.items() if k != "full_banner"} for item in found_items]
            rep = {
                "target": target,
                "ip": tip,
                "mode": mode_ch,
                "os_guess": os_g,
                "duration_seconds": round(el, 2),
                "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                "ports": export_ports,
            }
            self.ui_queue.put(("host_done", rep, os_conf, found_items))

        self.ui_queue.put(("batch_done", total_targets))

    def _poll_queue(self):
        try:
            while True:
                msg = self.ui_queue.get_nowait()
                kind = msg[0]

                if kind == "progress":
                    _, pct, text = msg
                    self.progress["value"] = pct
                    self.status_var.set(text)

                elif kind == "host_start":
                    _, target, prefix_lbl = msg
                    for r in self.tree.get_children():
                        self.tree.delete(r)
                    for r in self.find_tree.get_children():
                        self.find_tree.delete(r)
                    self.live_items.clear()
                    self.live_findings_count = 0
                    self.os_lbl.config(text=f"OS: Scanning {target}...")
                    self.open_lbl.config(text="Open: 0")
                    self.find_lbl.config(text="Findings: 0")
                    self.status_var.set(f"{prefix_lbl} Resolving...")

                elif kind == "port_found":
                    item = msg[1]
                    idx = len(self.live_items)
                    self.live_items.append(item)
                    self._insert_port_row(item, idx)
                    if idx == 0:
                        self._render_port_in_inspector(item)
                    self.open_lbl.config(text=f"Open: {len(self.live_items)}")
                    for sev, desc in item.get("findings", []):
                        self.live_findings_count += 1
                        plbl = f"{item['port']}/{item['proto']}"
                        self.find_tree.insert("", "end", values=(sev, plbl, desc), tags=(sev,))
                    self.find_lbl.config(text=f"Findings: {self.live_findings_count}")

                elif kind == "host_done":
                    _, rep, os_conf, full_items = msg
                    key = f"{rep['target']} ({rep['ip']})"
                    self.sessions[key] = {
                        "report": rep,
                        "os_conf": os_conf,
                        "full_items": full_items,
                    }
                    self.active_session_key = key

                    if self.session_tree.exists(key):
                        self.session_tree.item(key, values=(rep["target"], len(rep["ports"])))
                    else:
                        self.session_tree.insert("", "end", iid=key, values=(rep["target"], len(rep["ports"])))
                    self.session_tree.selection_set(key)
                    self._render_session(key)

                elif kind == "host_error":
                    self.status_var.set(msg[1])

                elif kind == "batch_done":
                    _, count = msg
                    self._set_running_state(False)
                    self.progress["value"] = 100
                    state_txt = "Stopped early" if self.stop_event.is_set() else "Completed"
                    self.status_var.set(f"{state_txt}: Finished scanning {count} target(s).")

                elif kind == "subnet_done":
                    _, live, arp_map, el = msg
                    self._set_running_state(False)
                    self.progress["value"] = 100
                    for ip_f, method, rdns in live:
                        mac = arp_map.get(ip_f, "-")
                        vendor = lookup_vendor(mac)
                        self.host_tree.insert("", "end", values=(ip_f, method, mac, vendor, rdns))
                    self.status_var.set(f"Subnet sweep complete: {len(live)} live host(s) found in {el:.2f}s.")

        except queue.Empty:
            pass
        if self.root.winfo_exists():
            self.root.after(80, self._poll_queue)

    def _insert_port_row(self, item, idx: int = 0):
        extra = []
        if item.get("tls"):
            t = item["tls"]
            cn = f" ({t['cn']})" if t.get("cn") else ""
            extra.append(f"{t['tls_version']}{cn}")
        if item.get("title"):
            extra.append(f"Title: {item['title']}")

        has_high = any(s in ("CRITICAL", "HIGH") for s, _ in item.get("findings", []))
        if has_high:
            tag = "alert"
        elif item["proto"] == "udp":
            tag = "udp"
        else:
            tag = "odd" if idx % 2 else "even"

        self.tree.insert(
            "",
            "end",
            values=(
                f"{item['port']}/{item['proto'].upper()}",
                "OPEN",
                item["service"] or "unknown",
                item["product"] or "-",
                " | ".join(extra) or "-",
                item["banner"] or "-",
            ),
            tags=(tag,),
        )

    def compare_baseline(self):
        if not self.active_session_key or self.active_session_key not in self.sessions:
            return
        path = filedialog.askopenfilename(
            title="Select Baseline JSON Scan Report",
            filetypes=[("JSON Scan Reports", "*.json"), ("All Files", "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                base_rep = json.load(f)
        except Exception as exc:
            messagebox.showerror("Load Error", f"Could not read JSON baseline: {exc}")
            return

        cur_rep = self.sessions[self.active_session_key]["report"]
        base_map = {(p["port"], p["proto"]): p for p in base_rep.get("ports", [])}
        cur_map = {(p["port"], p["proto"]): p for p in cur_rep.get("ports", [])}

        for r in self.diff_tree.get_children():
            self.diff_tree.delete(r)

        all_keys = sorted(set(base_map.keys()) | set(cur_map.keys()), key=lambda x: (x[1], x[0]))
        changes = 0
        for port, proto in all_keys:
            plbl = f"{port}/{proto.upper()}"
            if (port, proto) not in base_map:
                cur_p = cur_map[(port, proto)]
                self.diff_tree.insert("", "end", values=("NEW PORT", plbl, f"{cur_p['service']} ({cur_p.get('product') or 'no version'})"), tags=("NEW",))
                changes += 1
            elif (port, proto) not in cur_map:
                old_p = base_map[(port, proto)]
                self.diff_tree.insert("", "end", values=("CLOSED", plbl, f"Was {old_p['service']} ({old_p.get('product') or 'no version'})"), tags=("CLOSED",))
                changes += 1
            else:
                old_p = base_map[(port, proto)]
                cur_p = cur_map[(port, proto)]
                if old_p.get("product") != cur_p.get("product") or old_p.get("service") != cur_p.get("service"):
                    self.diff_tree.insert(
                        "",
                        "end",
                        values=(
                            "CHANGED",
                            plbl,
                            f"{old_p['service']} [{old_p.get('product') or '-'}]  ->  {cur_p['service']} [{cur_p.get('product') or '-'}]",
                        ),
                        tags=("CHANGED",),
                    )
                    changes += 1
                else:
                    self.diff_tree.insert("", "end", values=("UNCHANGED", plbl, f"{cur_p['service']} ({cur_p.get('product') or '-'})"), tags=("UNCHANGED",))

        self.notebook.select(3)
        self.status_var.set(f"Baseline diff complete against {os.path.basename(path)}: {changes} change(s) detected.")

    def export_report(self, fmt: str):
        if not self.active_session_key or self.active_session_key not in self.sessions:
            return
        rep = self.sessions[self.active_session_key]["report"]
        ip_slug = rep["ip"].replace(".", "_").replace(":", "_")
        default_name = f"scan_{ip_slug}_{rep['mode']}.{fmt}"
        path = filedialog.asksaveasfilename(
            defaultextension=f".{fmt}",
            initialfile=default_name,
            filetypes=[(f"{fmt.upper()} Files", f"*.{fmt}"), ("All Files", "*.*")],
        )
        if not path:
            return
        try:
            if fmt == "json":
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(rep, f, indent=2)
            else:
                export_html(path, rep)
            self.status_var.set(f"Report saved to {path}")
        except Exception as exc:
            messagebox.showerror("Export Failed", str(exc))


if __name__ == "__main__":
    root = tk.Tk()
    app = DeepPyMapGUI(root)
    root.mainloop()
