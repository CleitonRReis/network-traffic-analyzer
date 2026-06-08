import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import ARP
from src.parser import parse_packet

def test_parse_tcp():
    pkt = IP(src="192.168.1.1", dst="10.0.0.1") / TCP(sport=12345, dport=80, flags="S")
    data = parse_packet(pkt)
    assert data is not None
    assert data["protocol"] == "TCP"
    assert data["src_ip"]   == "192.168.1.1"
    assert data["dst_port"] == 80
    assert "S" in data["flags"]
    print("✅ test_parse_tcp passed")

def test_parse_udp():
    pkt = IP(src="192.168.1.1", dst="8.8.8.8") / UDP(sport=54321, dport=53)
    data = parse_packet(pkt)
    assert data["protocol"] == "UDP"
    assert data["dst_port"] == 53
    assert data["flags"]    is None
    print("✅ test_parse_udp passed")

def test_parse_icmp():
    pkt = IP(src="192.168.1.1", dst="1.1.1.1") / ICMP()
    data = parse_packet(pkt)
    assert data["protocol"] == "ICMP"
    assert data["src_port"] is None
    print("✅ test_parse_icmp passed")

def test_non_ip_returns_none():
    data = parse_packet(ARP())
    assert data is None
    print("✅ test_non_ip_returns_none passed")

if __name__ == "__main__":
    test_parse_tcp(); test_parse_udp(); test_parse_icmp(); test_non_ip_returns_none()
    print("\n🎉 All parser tests passed!")
