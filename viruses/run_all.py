"""
EDR Virus Simulation Suite — run_all.py
========================================
Runs every simulation in sequence.
Usage: python run_all.py [backend_ip]

Example:
    python run_all.py 192.168.100.53
"""
import os
import subprocess
import sys
import time

HERE    = os.path.dirname(os.path.abspath(__file__))
BACKEND = sys.argv[1] if len(sys.argv) > 1 else "192.168.100.53"

SIMULATIONS = [
    # (label,                           script,                    extra_args)
    ("T1059.001  Encoded PowerShell",   "encoded_powershell.py",   []),
    ("T1547.001  Registry Persistence", "registry_persistence.py", []),
    ("T1562.001  Disable Defender",     "defender_disable.py",     []),
    ("T1105      Certutil Download",    "lolbin_certutil.py",      [f"http://{BACKEND}:8000/api/clients"]),
    ("T1027      Obfuscated Command",   "obfuscated_cmd.py",       []),
    ("T1003.001  LSASS Access",         "lsass_access.py",         []),
    ("T1071      C2 Beacon",            "c2_beacon.py",            [BACKEND]),
]

SEP = "=" * 60
print(SEP)
print(f"  EDR Virus Simulation Suite")
print(f"  Backend: {BACKEND}:8000")
print(SEP)

for label, script, args in SIMULATIONS:
    print(f"\n[*] {label}")
    print("-" * 40)
    path = os.path.join(HERE, script)
    subprocess.run([sys.executable, path] + args)
    time.sleep(2)

print(f"\n{SEP}")
print("  All simulations complete.")
print(f"  Check alerts: http://{BACKEND}:8000/api/alerts")
print(SEP)
