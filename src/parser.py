from typing import Optional
from scapy.layers.inet import IP, TCP, UDP, ICMP

def parse_packet(packet) -> Optional[dict]:
    """
    Extract relevant fields from a Scapy packet.
    Returns None if the packet has no IP layer (e.g. ARP, broadcasts).

    TCP flags reference:
      S  = SYN   (connection start)
      A  = ACK   (acknowledgment)
      F  = FIN   (connection close)
      R  = RST   (forced reset — may indicate port scan or rejection)
      P  = PSH   (push data immediately)
      SA = SYN+ACK (handshake response)
    """
    if not packet.haslayer(IP):
        return None

    ip_layer = packet[IP]
    data = {
        "src_ip":      ip_layer.src,
        "dst_ip":      ip_layer.dst,
        "src_port":    None,
        "dst_port":    None,
        "protocol":    "OTHER",
        "packet_size": len(packet),
        "flags":       None,
        "is_alert":    0,
    }

    if packet.haslayer(TCP):
        tcp = packet[TCP]
        data["protocol"]  = "TCP"
        data["src_port"]  = tcp.sport
        data["dst_port"]  = tcp.dport
        data["flags"]     = str(tcp.flags)
    elif packet.haslayer(UDP):
        udp = packet[UDP]
        data["protocol"] = "UDP"
        data["src_port"] = udp.sport
        data["dst_port"] = udp.dport
    elif packet.haslayer(ICMP):
        data["protocol"] = "ICMP"

    return data
