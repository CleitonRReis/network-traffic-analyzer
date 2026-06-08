"""
capture.py — Packet capture engine using Scapy.

Run with sudo (required for raw socket access):
  sudo python3 -m src.capture
"""

import os, signal, sys
from loguru import logger
from dotenv import load_dotenv
from scapy.all import sniff
from src.parser   import parse_packet
from src.detector import analyse
from src.database import get_connection, create_tables, insert_packet

load_dotenv()

INTERFACE    = os.getenv("NETWORK_INTERFACE", "en0")
DB_PATH      = os.getenv("DB_PATH", "data/traffic.db")
LOG_PATH     = os.getenv("LOG_PATH", "data/logs/analyzer.log")
PACKET_COUNT = int(os.getenv("PACKET_COUNT", "0"))

logger.remove()
logger.add(sys.stdout, format="<green>{time:HH:mm:ss}</green> | <level>{level}</level> | {message}")
logger.add(LOG_PATH, rotation="10 MB", retention="7 days")

_conn          = None
_packet_count  = 0

def process_packet(packet) -> None:
    """
    Callback invoked by Scapy for every captured packet.
    Pipeline: raw packet → parser → detector → database → log
    """
    global _packet_count

    data = parse_packet(packet)
    if data is None:
        return

    is_alert, reason = analyse(data)
    data["is_alert"] = 1 if is_alert else 0

    insert_packet(_conn, data)
    _packet_count += 1

    if is_alert:
        logger.warning(f"🚨 ALERT #{_packet_count} | {reason}")
    elif _packet_count % 50 == 0:
        logger.info(
            f"📦 {_packet_count} packets captured | "
            f"{data['protocol']} {data['src_ip']}:{data['src_port']} "
            f"→ {data['dst_ip']}:{data['dst_port']}"
        )

def handle_exit(sig, frame):
    logger.info(f"\n✅ Capture stopped. Total: {_packet_count} packets saved.")
    if _conn:
        _conn.close()
    sys.exit(0)

def start_capture():
    global _conn
    if os.geteuid() != 0:
        logger.error("❌ Root privileges required. Run: sudo python3 -m src.capture")
        sys.exit(1)
    _conn = get_connection(DB_PATH)
    create_tables(_conn)
    signal.signal(signal.SIGINT, handle_exit)
    logger.info(f"🔍 Listening on interface: {INTERFACE} | DB: {DB_PATH}")
    logger.info("   Press Ctrl+C to stop.\n")
    sniff(iface=INTERFACE, prn=process_packet, store=False, count=PACKET_COUNT, filter="ip")

if __name__ == "__main__":
    start_capture()
