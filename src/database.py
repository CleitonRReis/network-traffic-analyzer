import sqlite3
import os
from loguru import logger

def get_connection(db_path: str) -> sqlite3.Connection:
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path, isolation_level=None)
    conn.row_factory = sqlite3.Row
    return conn

def create_tables(conn: sqlite3.Connection) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS packets (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp    DATETIME DEFAULT CURRENT_TIMESTAMP,
            src_ip       TEXT NOT NULL,
            dst_ip       TEXT NOT NULL,
            src_port     INTEGER,
            dst_port     INTEGER,
            protocol     TEXT NOT NULL,
            packet_size  INTEGER,
            flags        TEXT,
            is_alert     BOOLEAN DEFAULT 0
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_src_ip    ON packets(src_ip)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_dst_ip    ON packets(dst_ip)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_protocol  ON packets(protocol)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_is_alert  ON packets(is_alert)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_timestamp ON packets(timestamp)")
    logger.info("Database initialized.")

def insert_packet(conn: sqlite3.Connection, packet_data: dict) -> None:
    conn.execute("""
        INSERT INTO packets
            (src_ip, dst_ip, src_port, dst_port, protocol, packet_size, flags, is_alert)
        VALUES
            (:src_ip, :dst_ip, :src_port, :dst_port, :protocol, :packet_size, :flags, :is_alert)
    """, packet_data)

def get_recent_packets(conn: sqlite3.Connection, limit: int = 100) -> list:
    cursor = conn.execute(
        "SELECT * FROM packets ORDER BY timestamp DESC LIMIT ?", (limit,)
    )
    return [dict(row) for row in cursor.fetchall()]

def get_alerts(conn: sqlite3.Connection, limit: int = 50) -> list:
    cursor = conn.execute(
        "SELECT * FROM packets WHERE is_alert = 1 ORDER BY timestamp DESC LIMIT ?", (limit,)
    )
    return [dict(row) for row in cursor.fetchall()]

def get_stats(conn: sqlite3.Connection) -> dict:
    stats = {}
    stats["total"]  = conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0]
    stats["alerts"] = conn.execute("SELECT COUNT(*) FROM packets WHERE is_alert = 1").fetchone()[0]
    cursor = conn.execute("SELECT protocol, COUNT(*) as count FROM packets GROUP BY protocol ORDER BY count DESC")
    stats["by_protocol"] = [dict(row) for row in cursor.fetchall()]
    cursor = conn.execute("SELECT src_ip, COUNT(*) as count FROM packets GROUP BY src_ip ORDER BY count DESC LIMIT 10")
    stats["top_src_ips"] = [dict(row) for row in cursor.fetchall()]
    cursor = conn.execute("SELECT dst_port, COUNT(*) as count FROM packets WHERE dst_port IS NOT NULL GROUP BY dst_port ORDER BY count DESC LIMIT 10")
    stats["top_dst_ports"] = [dict(row) for row in cursor.fetchall()]
    return stats
