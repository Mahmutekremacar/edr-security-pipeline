"""
T1027 — Obfuscated Command-Line Simulation
===========================================
Launches PowerShell via Start-Process with backtick-obfuscated ArgumentList.
Single-quoted args mean backticks are LITERAL in the spawned process
CommandLine as recorded by Sysmon EID 1.
Triggers: Sysmon EID 1 → ObfuscatedCommandLineDetector (_TICK_RE: 4+ `<letter>)
"""
import subprocess
import sys

# 'G`e`t`-`P`r`o`c`e`s`s' has 9 backtick-letter pairs — well over the 4 threshold
OBFUSCATED_CMD = (
    "Start-Process powershell "
    "-ArgumentList '-NonInteractive','-NoProfile','-Command',"
    "'G`e`t`-`P`r`o`c`e`s`s | Select-Object -First 1 | Out-Null' "
    "-Wait -NoNewWindow"
)

print("[obfuscated_cmd] Launching backtick-obfuscated PowerShell via Start-Process...")
r = subprocess.run(
    ["powershell.exe", "-NonInteractive", "-NoProfile", "-Command", OBFUSCATED_CMD],
    capture_output=True, text=True, timeout=20,
)
print(f"[obfuscated_cmd] Exit: {r.returncode}")
print(
    "[obfuscated_cmd] Done. Sysmon EID 1 for the spawned powershell.exe "
    "should show G`e`t`-`P`r`o`c`e`s`s in CommandLine."
)
