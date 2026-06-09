"""
T1059.001 — Encoded PowerShell Simulation
==========================================
Runs powershell.exe with -EncodedCommand flag (base64 payload).
Triggers: Sysmon EID 1 (Process Create) → SuspiciousCommandLineDetector
                                         → ObfuscatedCommandLineDetector
"""
import base64
import subprocess
import sys

# Harmless payload: Write-Output 'EDR_TEST_T1059'
PAYLOAD = "Write-Output 'EDR_TEST_T1059_OK'"
encoded = base64.b64encode(PAYLOAD.encode("utf-16-le")).decode()

print(f"[encoded_powershell] Payload : {PAYLOAD}")
print(f"[encoded_powershell] Encoded : {encoded[:50]}...")
print(f"[encoded_powershell] Running powershell -EncodedCommand ...")

result = subprocess.run(
    [
        "powershell.exe",
        "-NonInteractive",
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-EncodedCommand", encoded,
    ],
    capture_output=True,
    text=True,
    timeout=15,
)

print(f"[encoded_powershell] Exit  : {result.returncode}")
print(f"[encoded_powershell] Output: {result.stdout.strip()}")
print("[encoded_powershell] Done. Sysmon EID 1 should show -EncodedCommand in CommandLine.")
