import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from src.detector import analyse, _port_tracker, _rst_tracker, _icmp_tracker

def _clear():
    _port_tracker.clear(); _rst_tracker.clear(); _icmp_tracker.clear()

def test_sensitive_port():
    _clear()
    is_alert, reason = analyse({"src_ip":"10.0.0.99","dst_ip":"192.168.1.1","dst_port":22,"protocol":"TCP","flags":"S"})
    assert is_alert and "22" in reason
    print("✅ test_sensitive_port passed")

def test_normal_https():
    _clear()
    is_alert, _ = analyse({"src_ip":"192.168.1.50","dst_ip":"1.1.1.1","dst_port":443,"protocol":"TCP","flags":"S"})
    assert not is_alert
    print("✅ test_normal_https passed")

def test_port_scan():
    _clear()
    src = "192.168.1.200"
    for port in range(1, 20):
        is_alert, reason = analyse({"src_ip":src,"dst_ip":"192.168.1.1","dst_port":port,"protocol":"TCP","flags":"S"})
        if is_alert:
            assert "port scan" in reason.lower()
            print(f"✅ test_port_scan passed — alert triggered at port {port}")
            return
    assert False, "Port scan not detected"

def test_icmp_flood():
    _clear()
    for _ in range(35):
        is_alert, reason = analyse({"src_ip":"10.10.10.10","dst_ip":"192.168.1.1","dst_port":None,"protocol":"ICMP","flags":None})
        if is_alert:
            assert "icmp" in reason.lower()
            print("✅ test_icmp_flood passed")
            return
    assert False, "ICMP flood not detected"

if __name__ == "__main__":
    test_sensitive_port(); test_normal_https(); test_port_scan(); test_icmp_flood()
    print("\n🎉 All detector tests passed!")
