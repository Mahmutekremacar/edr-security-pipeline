"""
T1547.001 — Registry Run Key Persistence Simulation
====================================================
Writes a value to HKCU\\...\\Run, waits, then removes it.
Triggers: Sysmon EID 12/13 (Registry Set) → RegistryPersistenceDetector
"""
import subprocess
import sys
import time

REG_PATH   = r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
VALUE_NAME = "EDRVirusTest"
VALUE_DATA = r"C:\Windows\System32\calc.exe"
DWELL_SECS = 5    # how long to leave the key before cleanup

print(f"[registry_persistence] Adding Run key: {VALUE_NAME} = {VALUE_DATA}")
r = subprocess.run(
    ["reg", "add", REG_PATH, "/v", VALUE_NAME, "/t", "REG_SZ", "/d", VALUE_DATA, "/f"],
    capture_output=True, text=True,
)
if r.returncode == 0:
    print("[registry_persistence] Key added. Sysmon EID 13 should fire.")
else:
    print(f"[registry_persistence] ERROR: {r.stderr.strip()}")
    sys.exit(1)

print(f"[registry_persistence] Waiting {DWELL_SECS}s before cleanup...")
time.sleep(DWELL_SECS)

print("[registry_persistence] Removing Run key (cleanup)...")
subprocess.run(
    ["reg", "delete", REG_PATH, "/v", VALUE_NAME, "/f"],
    capture_output=True,
)
print("[registry_persistence] Done.")
