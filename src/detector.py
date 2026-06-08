"""
Rule-based anomaly detector.

Rules:
  1. Sensitive ports  — access to critical services (SSH, RDP, DBs, etc.)
  2. Port scan        — many distinct ports from the same IP within 1 minute
  3. RST flood        — high volume of TCP resets from the same IP
  4. ICMP flood       — high volume of pings from the same IP
"""

from collections import defaultdict
from datetime import datetime, timedelta

WINDOW_SECONDS       = 60
PORT_SCAN_THRESHOLD  = 15
RST_FLOOD_THRESHOLD  = 20
ICMP_FLOOD_THRESHOLD = 30

SENSITIVE_PORTS = {
    22:    "SSH",
    23:    "Telnet (unencrypted!)",
    3389:  "RDP (Remote Desktop)",
    445:   "SMB (file sharing)",
    3306:  "MySQL",
    5432:  "PostgreSQL",
    6379:  "Redis",
    27017: "MongoDB",
}

_port_tracker: dict = defaultdict(dict)
_rst_tracker:  dict = defaultdict(list)
_icmp_tracker: dict = defaultdict(list)

def _clean_old_entries(tracker, ip, window):
    cutoff = datetime.now() - timedelta(seconds=window)
    if isinstance(tracker[ip], list):
        tracker[ip] = [t for t in tracker[ip] if t > cutoff]
    elif isinstance(tracker[ip], dict):
        tracker[ip] = {p: t for p, t in tracker[ip].items() if t > cutoff}

def analyse(packet_data: dict) -> tuple[bool, str]:
    """
    Evaluate packet data against detection rules.
    Returns (True, reason) if suspicious, (False, "") if normal.
    """
    src_ip   = packet_data.get("src_ip")
    dst_port = packet_data.get("dst_port")
    protocol = packet_data.get("protocol")
    flags    = packet_data.get("flags", "")
    now      = datetime.now()

    # Rule 1: Sensitive ports
    if dst_port in SENSITIVE_PORTS:
        return True, f"Access to sensitive port {dst_port} ({SENSITIVE_PORTS[dst_port]}) from {src_ip}"

    # Rule 2: Port scan
    if protocol == "TCP" and dst_port:
        _clean_old_entries(_port_tracker, src_ip, WINDOW_SECONDS)
        _port_tracker[src_ip][dst_port] = now
        if len(_port_tracker[src_ip]) >= PORT_SCAN_THRESHOLD:
            return True, f"Possible port scan: {src_ip} hit {len(_port_tracker[src_ip])} distinct ports in the last minute"

    # Rule 3: RST flood
    if protocol == "TCP" and flags and "R" in flags:
        _clean_old_entries(_rst_tracker, src_ip, WINDOW_SECONDS)
        _rst_tracker[src_ip].append(now)
        if len(_rst_tracker[src_ip]) >= RST_FLOOD_THRESHOLD:
            return True, f"RST flood: {src_ip} sent {len(_rst_tracker[src_ip])} resets in the last minute"

    # Rule 4: ICMP flood
    if protocol == "ICMP":
        _clean_old_entries(_icmp_tracker, src_ip, WINDOW_SECONDS)
        _icmp_tracker[src_ip].append(now)
        if len(_icmp_tracker[src_ip]) >= ICMP_FLOOD_THRESHOLD:
            return True, f"ICMP flood: {src_ip} sent {len(_icmp_tracker[src_ip])} pings in the last minute"

    return False, ""
