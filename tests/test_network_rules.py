import sys
import os
import pytest

# --- PATH FIX ---
# Tell Python to include the 'app' folder in its search path BEFORE importing anything
current_dir = os.path.dirname(os.path.abspath(__file__))
app_dir = os.path.abspath(os.path.join(current_dir, "..", "src", "backend", "app"))
sys.path.insert(0, app_dir)
# ----------------

# Notice this import is much shorter now!
from detection.rules import NetworkTrafficDetector

# A simple mock class to simulate the PolymorphicLogEvent
class MockNetworkEvent:
    def __init__(self, dest_port, source_ip, dest_ip, event_type="network"):
        self.event_type = event_type
        self.dest_port = dest_port
        self.source_ip = source_ip
        self.dest_ip = dest_ip

def test_c2_port_alert():
    detector = NetworkTrafficDetector()
    event = MockNetworkEvent(dest_port=4444, source_ip="192.168.1.10", dest_ip="8.8.8.8")
    alert = detector.analyze(event)
    
    assert alert is not None
    assert "[HIGH]" in alert
    assert "C2 port 4444" in alert

def test_protocol_exfiltration_alert():
    detector = NetworkTrafficDetector()
    event = MockNetworkEvent(dest_port=50000, source_ip="10.0.0.5", dest_ip="8.8.8.8")
    alert = detector.analyze(event)
    
    assert alert is not None
    assert "[MEDIUM]" in alert
    assert "External IP 8.8.8.8" in alert

def test_standard_web_traffic_passes():
    detector = NetworkTrafficDetector()
    event = MockNetworkEvent(dest_port=443, source_ip="192.168.1.10", dest_ip="8.8.8.8")
    alert = detector.analyze(event)
    
    assert alert is None

def test_internal_to_internal_passes():
    detector = NetworkTrafficDetector()
    event = MockNetworkEvent(dest_port=50000, source_ip="192.168.1.10", dest_ip="192.168.1.20")
    alert = detector.analyze(event)
    
    assert alert is None