import re
from typing import Optional

from schemas.logs import PolymorphicLogEvent
from detection.base import BaseDetector, _is_sysmon, _ed, _image, _cmdline
from detection.factory import DetectorFactory

_DEFENDER_CMDLINES = re.compile(
    r"(set-mppreference.*disable"
    r"|add-mppreference.*exclusion"
    r"|disablerealtimemonitoring"
    r"|disablebehaviormonitoring"
    r"|disableioavprotection"
    r"|disablescriptscanning)",
    re.IGNORECASE,
)


@DetectorFactory.register
class DefenderTamperingDetector(BaseDetector):
    name = "AV / Defender Tampering"
    severity = "critical"
    mitre_tactic = "defense-evasion"
    mitre_technique_id = "T1562.001"
    mitre_technique_name = "Disable or Modify Tools"

    def describe(self) -> str:
        return "Detects PowerShell commands that disable Windows Defender."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_sysmon(event, "1"):
            return None
        ed      = _ed(event)
        if not ed:
            return None
            
        image   = _image(ed)
        cmdline = _cmdline(ed)
        if image in ("powershell.exe", "pwsh.exe") and _DEFENDER_CMDLINES.search(cmdline):
            return self._hit(f"Defender tamper command: {cmdline[:200]}")
        return None


_FIREWALL_CMDLINES = re.compile(
    r"(netsh.*firewall.*set"
    r"|netsh.*advfirewall.*set.*allprofiles.*state.*off"
    r"|netsh.*advfirewall.*firewall.*add.*rule.*allow"
    r"|set-netfirewallprofile.*-enabled.*false)",
    re.IGNORECASE,
)


@DetectorFactory.register
class FirewallTamperingDetector(BaseDetector):
    name = "Firewall Tampering"
    severity = "high"
    mitre_tactic = "defense-evasion"
    mitre_technique_id = "T1562.004"
    mitre_technique_name = "Disable or Modify System Firewall"

    def describe(self) -> str:
        return "Detects commands that disable or weaken the Windows firewall."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_sysmon(event, "1"):
            return None
        ed      = _ed(event)
        if not ed:
            return None
            
        cmdline = _cmdline(ed)
        if _FIREWALL_CMDLINES.search(cmdline):
            return self._hit(f"Firewall tamper command: {cmdline[:200]}")
        return None


_PS_SUSPICIOUS_PATTERNS = re.compile(
    r"(-enc|-encodedcommand|-e\s+[A-Za-z0-9+/]{20})"
    r"|(iex\s*\(|invoke-expression)"
    r"|(downloadstring|downloadfile|webclient)"
    r"|(-nop|-noprofile.*-w.*hidden|-windowstyle\s+hidden)"
    r"|(bypass.*executionpolicy|executionpolicy.*bypass)",
    re.IGNORECASE,
)


@DetectorFactory.register
class SuspiciousCommandLineDetector(BaseDetector):
    name = "Suspicious Command-Line"
    severity = "high"
    mitre_tactic = "execution"
    mitre_technique_id = "T1059.001"
    mitre_technique_name = "PowerShell"

    def describe(self) -> str:
        return "Flags PowerShell encoded commands, download cradles, hidden windows."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_sysmon(event, "1"):
            return None
        ed      = _ed(event)
        if not ed:
            return None
            
        image   = _image(ed)
        cmdline = _cmdline(ed)
        if image not in ("powershell.exe", "pwsh.exe"):
            return None
        if _PS_SUSPICIOUS_PATTERNS.search(cmdline):
            return self._hit(f"Suspicious PS flag/pattern in: {cmdline[:200]}")
        return None


@DetectorFactory.register
class ObfuscatedCommandLineDetector(BaseDetector):
    name = "Obfuscated Command-Line"
    severity = "medium"
    mitre_tactic = "defense-evasion"
    mitre_technique_id = "T1027"
    mitre_technique_name = "Obfuscated Files or Information"

    _CARET_RE  = re.compile(r"(\^.){6,}")
    _TICK_RE   = re.compile(r"(`[a-z]){4,}", re.IGNORECASE)
    _B64_RE    = re.compile(r"[A-Za-z0-9+/]{100,}={0,2}")
    _CONCAT_RE = re.compile(r"(\+\s*[\"'][a-z]{1,3}[\"']\s*){4,}", re.IGNORECASE)

    def describe(self) -> str:
        return "Heuristic: caret/backtick obfuscation, long base64 blobs, string concatenation."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_sysmon(event, "1"):
            return None
        ed      = _ed(event)
        if not ed:
            return None
            
        cmdline = _cmdline(ed)
        if len(cmdline) > 4096:
            return self._hit(f"Abnormally long command line ({len(cmdline)} chars)")
        if self._CARET_RE.search(cmdline):
            return self._hit("Caret-obfuscated command line detected")
        if self._TICK_RE.search(cmdline):
            return self._hit("Backtick-obfuscated PowerShell command line detected")
        if self._B64_RE.search(cmdline):
            return self._hit("Large base64 blob in command line")
        if self._CONCAT_RE.search(cmdline):
            return self._hit("Heavy string-concatenation obfuscation", severity="low")
        return None


_SUSPICIOUS_DIRS = re.compile(
    r"(\\temp\\|\\tmp\\|\\appdata\\local\\temp\\"
    r"|\\appdata\\roaming\\"
    r"|\\programdata\\"
    r"|\\users\\public\\"
    r"|\\recycle\\"
    r"|\\windows\\temp\\)",
    re.IGNORECASE,
)
_DOUBLE_EXT = re.compile(
    r"\.(pdf|doc|docx|xls|xlsx|jpg|png)\.(exe|bat|vbs|ps1|js)$",
    re.IGNORECASE,
)

@DetectorFactory.register
class SuspiciousExecutionPathDetector(BaseDetector):
    name = "Suspicious Execution Path"
    severity = "high"
    mitre_tactic = "defense-evasion"
    mitre_technique_id = "T1036.005"
    mitre_technique_name = "Match Legitimate Name or Location"

    def describe(self) -> str:
        return "Flags executables launched from Temp/AppData directories."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_sysmon(event, "1"):
            return None
        ed    = _ed(event)
        if not ed:
            return None
            
        image = (getattr(ed, "Image", None) or "").lower()
        if _SUSPICIOUS_DIRS.search(image):
            return self._hit(f"Executable in suspicious path: {image}")
        if _DOUBLE_EXT.search(image):
            return self._hit(f"Double-extension executable: {image}")
        return None


_SYSTEM_PROCESS_NAMES = {
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe",
    "services.exe", "smss.exe", "wininit.exe", "explorer.exe",
    "taskhost.exe", "taskhostw.exe",
}
_SYSTEM_DIRS = re.compile(
    r"^c:\\windows\\system32\\|^c:\\windows\\syswow64\\",
    re.IGNORECASE,
)

@DetectorFactory.register
class SystemProcessSpoofDetector(BaseDetector):
    name = "System Process Spoof Detector"
    severity = "critical"
    mitre_tactic = "defense-evasion"
    mitre_technique_id = "T1036.005"
    mitre_technique_name = "Match Legitimate Name or Location"

    def describe(self) -> str:
        return "Detects system process names running from non-system directories."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_sysmon(event, "1"):
            return None
        ed    = _ed(event)
        if not ed:
            return None
            
        image = (getattr(ed, "Image", None) or "").lower()
        name  = image.split("\\")[-1]
        if name in _SYSTEM_PROCESS_NAMES and not _SYSTEM_DIRS.match(image):
            return self._hit(f"System process name '{name}' running from: {image}")
        return None