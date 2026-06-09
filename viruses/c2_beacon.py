"""
T1071 — C2 Beacon Simulation
=============================
Opens a TCP connection to port 4444 on the target host.
Triggers: Sysmon EID 3 (Network Connection) → C2PortDetector
"""
import socket
import sys
import time

TARGET = sys.argv[1] if len(sys.argv) > 1 else "192.168.100.53"
PORT   = 4444
BEACONS = 3

print(f"[c2_beacon] Simulating C2 beacon to {TARGET}:{PORT} ({BEACONS}x)")
for i in range(1, BEACONS + 1):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3)
        s.connect((TARGET, PORT))
        s.sendall(b"GET /beacon HTTP/1.0\r\n\r\n")
        s.close()
        print(f"[c2_beacon] Beacon {i}/{BEACONS} sent")
    except Exception as e:
        print(f"[c2_beacon] Beacon {i}/{BEACONS} failed (expected if port closed): {e}")
    time.sleep(1)

print("[c2_beacon] Done. Sysmon EID 3 should show outbound port 4444 connection.")
