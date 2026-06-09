"""
T1562.001 — Disable Windows Defender Simulation
================================================
Runs Set-MpPreference -DisableRealtimeMonitoring 1, waits, re-enables.
Triggers: Sysmon EID 1 (Process Create) → DefenderTamperingDetector
"""
import subprocess
import sys
import time

DWELL_SECS = 5

def run_ps(cmd: str) -> int:
    r = subprocess.run(
        ["powershell.exe", "-NonInteractive", "-NoProfile", "-Command", cmd],
        capture_output=True, text=True, timeout=15,
    )
    return r.returncode

print("[defender_disable] Disabling Defender real-time monitoring (Set-MpPreference)...")
rc = run_ps("Set-MpPreference -DisableRealtimeMonitoring 1")
if rc == 0:
    print("[defender_disable] Disabled. Sysmon EID 1 should show the command.")
else:
    print(f"[defender_disable] Command failed (rc={rc}) — may need admin rights. Still generates EID 1.")

print(f"[defender_disable] Waiting {DWELL_SECS}s...")
time.sleep(DWELL_SECS)

print("[defender_disable] Re-enabling Defender...")
run_ps("Set-MpPreference -DisableRealtimeMonitoring 0")
print("[defender_disable] Done.")
