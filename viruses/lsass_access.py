"""
T1003.001 — LSASS Memory Access Simulation
===========================================
Opens a handle to lsass.exe with PROCESS_VM_READ access.
Triggers: Sysmon EID 10 (ProcessAccess) → LsassDumpDetector

Requires: running as Administrator.
The handle is immediately closed — no dump is written.
"""
import ctypes
import ctypes.wintypes
import subprocess
import sys

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ           = 0x0010


def get_lsass_pid() -> int | None:
    r = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", "(Get-Process lsass).Id"],
        capture_output=True, text=True, timeout=10,
    )
    try:
        return int(r.stdout.strip())
    except ValueError:
        return None


print("[lsass_access] Locating lsass.exe PID...")
pid = get_lsass_pid()
if pid is None:
    print("[lsass_access] Could not resolve LSASS PID (not Windows or access denied).")
    sys.exit(1)

print(f"[lsass_access] LSASS PID: {pid}")
print("[lsass_access] Opening handle with PROCESS_VM_READ...")

kernel32 = ctypes.windll.kernel32
handle = kernel32.OpenProcess(
    PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
    False,
    pid,
)
if handle:
    print(f"[lsass_access] Handle obtained: {handle:#x}  ← Sysmon EID 10 should fire.")
    kernel32.CloseHandle(handle)
    print("[lsass_access] Handle closed (no dump written).")
else:
    err = kernel32.GetLastError()
    print(
        f"[lsass_access] OpenProcess failed (error={err}). "
        "Run as Administrator. Some Sysmon configs log failed access too."
    )

print("[lsass_access] Done.")
