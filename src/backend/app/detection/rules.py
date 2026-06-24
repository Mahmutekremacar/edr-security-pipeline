"""
EDR Detection Rules
===================
All detectors return Optional[str] — a formatted alert string on a hit, None
otherwise.  Each class also carries MITRE ATT&CK metadata as class attributes
so the pipeline can store them alongside the alert text.

Kept intact (tests / other-developer imports rely on these by name):
  - DummyAnomalyDetector
  - NetworkTrafficDetector    ← also superseded by C2PortDetector, kept for tests
  - TungTungVirusDetector     ← team demo: pops PySide6 alert on specific IP
"""
import ipaddress
import re
import sys
from abc import ABC, abstractmethod
from typing import List, Optional, Any

from schemas.logs import PolymorphicLogEvent
from detection.notifications import notifications


# ===========================================================================
# Base
# ===========================================================================

class BaseDetector(ABC):
    name: str = "unnamed"
    severity: str = "medium"
    mitre_tactic: str = "unknown"
    mitre_technique_id: str = ""
    mitre_technique_name: str = ""

    def __init__(self, notifier: notifications = None):
        # notifier is optional — only TungTungVirusDetector uses it
        self.notifier = notifier

    @abstractmethod
    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        """Return a formatted alert string on a hit, None otherwise."""

    @abstractmethod
    def describe(self) -> str:
        """One-line description of this detector."""

    def _hit(self, message: str, severity: Optional[str] = None) -> str:
        sev = (severity or self.severity).upper()
        tech = f"[{self.mitre_technique_id}] " if self.mitre_technique_id else ""
        return f"[{sev}] {tech}{self.name}: {message}"


# ===========================================================================
# Helpers — shared across detectors
# ===========================================================================

def _is_sysmon(event: PolymorphicLogEvent, eid: str) -> bool:
    return (
        getattr(event, "event_type", "") == "sysmon"
        and str(getattr(event, "event_id", "")) == eid
    )


def _ed(event: PolymorphicLogEvent) -> Any:
    """Return Pydantic Objects safely."""
    return getattr(event, "EventData", None)


def _image(ed: Any) -> str:
    img = getattr(ed, "Image", None) or ""
    return img.lower().split("\\")[-1]


def _cmdline(ed: Any) -> str:
    return (getattr(ed, "CommandLine", None) or "").lower()


def is_private_ip(ip_str: str) -> bool:
    if not ip_str:
        return False
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return False


# ===========================================================================
# TEAM DEMO DETECTOR — TungTungVirusDetector
# Flags a specific IP and fires the PySide6 popup notification.
# DO NOT modify this detector.
# ===========================================================================

class TungTungVirusDetector(BaseDetector):
    name = "TungTung Virus Detector"
    severity = "very high"

    def describe(self) -> str:
        return "A basic placeholder detector that flags traffic to port 4444."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if event.event_type == "sysmon" and event.event_id == "3":
            ed_dict = event.EventData.model_dump() if event.EventData else {}
            for event_name, event_value in ed_dict.items():
                if event_name == "DestinationIp" and event_value == "193.175.30.1":
                    print("TungTungVirusDetector hit! Firing notification...")
                    if self.notifier:
                        self.notifier.get_notification(event)

        if event.event_type == "sysmon" and event.event_id == "13":
            ed_dict = event.EventData.model_dump() if event.EventData else {}
            for event_name, event_value in ed_dict.items():
                if event_name == "TargetObject" and event_value and "Spotify.exe" in str(event_value):
                    if self.notifier:
                        self.notifier.get_notification(event)

        return None


# ===========================================================================
# LEGACY detectors — kept so existing tests and imports don't break
# ===========================================================================

class DummyAnomalyDetector(BaseDetector):
    name = "Dummy Anomaly Detector"
    severity = "low"
    mitre_technique_id = "T1071"

    def describe(self) -> str:
        return "A basic placeholder detector that flags traffic to port 4444."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if event.event_type == "network":
            if str(event.dest_port) == "4444":
                return self._hit(
                    f"Suspicious network traffic to port 4444 from {event.source_ip}",
                    severity="low",
                )
        elif event.event_type == "sysmon":
            if str(getattr(event, "event_id", "")) == "3" and getattr(event, "EventData", None):
                dest_port = getattr(event.EventData, "DestinationPort", None)
                if str(dest_port) == "4444":
                    return self._hit("Sysmon EID-3: outbound port 4444", severity="low")
        return None


C2_PORTS = {4444, 1337, 31337, 9001, 6666, 6667, 6668, 9030,
            1234, 12345, 8888, 8889, 2222, 2223, 5555, 7777, 65535}
STANDARD_WEB_PORTS = {80, 443, 8080, 8443, 8000, 3000}


class NetworkTrafficDetector(BaseDetector):
    """Legacy name kept for backward-compatibility (tests import this)."""
    name = "Network Traffic & Protocol Anomaly Detector"
    severity = "high"
    mitre_tactic = "command-and-control"
    mitre_technique_id = "T1071"
    mitre_technique_name = "Application Layer Protocol"

    def describe(self) -> str:
        return "Detects connections to known C2 ports and suspicious internal→external traffic."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        dest_port = source_ip = dest_ip = None

        if getattr(event, "event_type", "") == "network":
            dest_port = getattr(event, "dest_port", None)
            source_ip = getattr(event, "source_ip", None)
            dest_ip   = getattr(event, "dest_ip", None)
        elif getattr(event, "event_type", "") == "sysmon":
            if str(getattr(event, "event_id", "")) == "3":
                ed = _ed(event)
                if ed:
                    dest_port = getattr(ed, "DestinationPort", None)
                    source_ip = getattr(ed, "SourceIp", None)
                    dest_ip   = getattr(ed, "DestinationIp", None)

        if dest_port is None:
            return None
        try:
            dest_port = int(dest_port)
        except (ValueError, TypeError):
            return None

        if dest_port in C2_PORTS:
            return self._hit(f"Outbound connection to C2 port {dest_port} from {source_ip}.")

        if dest_port not in STANDARD_WEB_PORTS and source_ip and dest_ip:
            if is_private_ip(source_ip) and not is_private_ip(dest_ip):
                return (
                    f"[MEDIUM] {self.name}: "
                    f"Internal IP {source_ip} connected to External IP {dest_ip} "
                    f"on non-standard port {dest_port}."
                )
        return None


# ===========================================================================
# NETWORK detectors
# ===========================================================================

class C2PortDetector(BaseDetector):
    name = "C2 Port Detector"
    severity = "high"
    mitre_tactic = "command-and-control"
    mitre_technique_id = "T1071"
    mitre_technique_name = "Application Layer Protocol"

    def describe(self) -> str:
        return "Flags outbound connections to known C2 / RAT default ports."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        dest_port = source_ip = None

        if getattr(event, "event_type", "") == "network":
            dest_port = getattr(event, "dest_port", None)
            source_ip = getattr(event, "source_ip", None)
        elif getattr(event, "event_type", "") == "sysmon":
            if str(getattr(event, "event_id", "")) == "3":
                ed = _ed(event)
                dest_port = getattr(ed, "DestinationPort", None)
                source_ip = getattr(ed, "SourceIp", None)

        if dest_port is None:
            return None
        try:
            dest_port = int(dest_port)
        except (ValueError, TypeError):
            return None

        if dest_port in C2_PORTS:
            return self._hit(f"Outbound connection to known C2 port {dest_port} (src={source_ip})")
        return None


class ProtocolMismatchDetector(BaseDetector):
    name = "Protocol Mismatch Detector"
    severity = "medium"
    mitre_tactic = "command-and-control"
    mitre_technique_id = "T1571"
    mitre_technique_name = "Non-Standard Port"

    def describe(self) -> str:
        return "Detects internal→external traffic on non-standard ports (possible C2 tunnelling)."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        dest_port = source_ip = dest_ip = None

        if getattr(event, "event_type", "") == "network":
            dest_port = getattr(event, "dest_port", None)
            source_ip = getattr(event, "source_ip", None)
            dest_ip   = getattr(event, "dest_ip", None)
        elif getattr(event, "event_type", "") == "sysmon":
            if str(getattr(event, "event_id", "")) == "3":
                ed = _ed(event)
                dest_port = getattr(ed, "DestinationPort", None)
                source_ip = getattr(ed, "SourceIp", None)
                dest_ip   = getattr(ed, "DestinationIp", None)

        if not all([dest_port, source_ip, dest_ip]):
            return None
        try:
            dest_port = int(dest_port)
        except (ValueError, TypeError):
            return None

        if dest_port not in STANDARD_WEB_PORTS and is_private_ip(source_ip) and not is_private_ip(dest_ip):
            return self._hit(
                f"Internal {source_ip} → External {dest_ip} on non-standard port {dest_port}"
            )
        return None


_SUSPICIOUS_DNS_PATTERNS = re.compile(
    r"(\.onion$|\.bit$|dyndns\.|no-ip\.|ddns\.|hopto\.|servebeer\.|zapto\."
    r"|chickenkiller\.|sytes\.net|myftp\.biz)",
    re.IGNORECASE,
)
_DGA_LABEL = re.compile(r"(?:^|\.)([a-z0-9]{20,})(?:\.|$)", re.IGNORECASE)


class SuspiciousDNSDetector(BaseDetector):
    name = "Suspicious DNS Query"
    severity = "medium"
    mitre_tactic = "command-and-control"
    mitre_technique_id = "T1071.004"
    mitre_technique_name = "DNS"

    def describe(self) -> str:
        return "Flags DGA-like domains, dynamic-DNS providers, and .onion queries (Sysmon EID 22)."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_sysmon(event, "22"):
            return None
        ed    = _ed(event)
        query = (getattr(ed, "QueryName", None) or "").lower()
        if not query:
            return None
        if _SUSPICIOUS_DNS_PATTERNS.search(query):
            return self._hit(f"Suspicious DNS query: {query}")
        if _DGA_LABEL.search(query):
            return self._hit(f"Possible DGA domain: {query}", severity="medium")
        return None


# ===========================================================================
# PROCESS detectors  (Sysmon EID 1 — Process Create)
# ===========================================================================

_SUSPICIOUS_PARENTS = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
    "msaccess.exe", "mspub.exe", "visio.exe",
    "acrord32.exe", "foxit reader.exe",
    "iexplore.exe", "chrome.exe", "firefox.exe", "msedge.exe",
}
_SUSPICIOUS_CHILDREN = {
    "cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "regsvr32.exe", "rundll32.exe", "certutil.exe",
    "net.exe", "net1.exe", "whoami.exe", "nltest.exe", "bitsadmin.exe",
}


class SuspiciousParentChildDetector(BaseDetector):
    name = "Suspicious Parent-Child Process"
    severity = "high"
    mitre_tactic = "execution"
    mitre_technique_id = "T1204.002"
    mitre_technique_name = "Malicious File"

    def describe(self) -> str:
        return "Flags shell/script children spawned by Office, browsers, or PDF readers."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_sysmon(event, "1"):
            return None
        ed = _ed(event)
        parent = getattr(ed, "ParentImage", None)
        if parent:
            parent = parent.lower().split("\\")[-1]
        else:
            parent = ""
    
        child  = _image(ed)
        if parent in _SUSPICIOUS_PARENTS and child in _SUSPICIOUS_CHILDREN:
            return self._hit(f"{parent} spawned {child}")
        return None


_LOLBIN_RULES: List[tuple] = [
    ("certutil.exe",   r"-urlcache|-decode|-encode",            "high",   "certutil used for download or encoding"),
    ("mshta.exe",      r"http[s]?://|vbscript:|javascript:",     "high",   "mshta executing remote/inline script"),
    ("regsvr32.exe",   r"/s.*scrobj|http[s]?://",                "high",   "regsvr32 squiblydoo / remote COM object"),
    ("rundll32.exe",   r"javascript:|vbscript:|http[s]?://|shell32", "high", "rundll32 executing script or remote payload"),
    ("wmic.exe",       r"process call create|os get|shadow",     "high",   "wmic lateral movement or shadow copy"),
    ("msiexec.exe",    r"http[s]?://|/q.*http",                  "high",   "msiexec installing remote package"),
    ("installutil.exe",r".",                                      "high",   "installutil AppDomain bypass"),
    ("cmstp.exe",      r".",                                      "high",   "cmstp UAC bypass / code exec"),
    ("odbcconf.exe",   r"regsvr|dll",                             "high",   "odbcconf DLL registration abuse"),
    ("forfiles.exe",   r"/c.*cmd|/c.*powershell",                 "medium", "forfiles spawning shell"),
]
_LOLBIN_COMPILED = [
    (binary, re.compile(pattern, re.IGNORECASE), severity, desc)
    for binary, pattern, severity, desc in _LOLBIN_RULES
]


class LolbinDetector(BaseDetector):
    name = "LOLBIN Abuse Detector"
    severity = "high"
    mitre_tactic = "defense-evasion"
    mitre_technique_id = "T1218"
    mitre_technique_name = "System Binary Proxy Execution"

    def describe(self) -> str:
        return "Detects living-off-the-land binary abuse (certutil, mshta, regsvr32, etc.)."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_sysmon(event, "1"):
            return None
        ed      = _ed(event)
        image   = _image(ed)
        cmdline = _cmdline(ed)
        for binary, pattern, severity, desc in _LOLBIN_COMPILED:
            if image == binary and pattern.search(cmdline):
                return self._hit(f"{desc} | cmd: {cmdline[:200]}", severity=severity)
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


class SuspiciousExecutionPathDetector(BaseDetector):
    name = "Suspicious Execution Path"
    severity = "high"
    mitre_tactic = "defense-evasion"
    mitre_technique_id = "T1036.005"
    mitre_technique_name = "Match Legitimate Name or Location"

    def describe(self) -> str:
        return "Flags executables launched from Temp/AppData/Public and double-extension files."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_sysmon(event, "1"):
            return None
        ed    = _ed(event)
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


class SystemProcessSpoofDetector(BaseDetector):
    name = "System Process Spoof Detector"
    severity = "critical"
    mitre_tactic = "defense-evasion"
    mitre_technique_id = "T1036.005"
    mitre_technique_name = "Match Legitimate Name or Location"

    def describe(self) -> str:
        return "Detects system process names running from non-system directories (masquerading)."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_sysmon(event, "1"):
            return None
        ed    = _ed(event)
        image = (getattr(ed, "Image", None) or "").lower()
        name  = image.split("\\")[-1]
        if name in _SYSTEM_PROCESS_NAMES and not _SYSTEM_DIRS.match(image):
            return self._hit(f"System process name '{name}' running from: {image}")
        return None


# ===========================================================================
# COMMAND-LINE detectors
# ===========================================================================

_PS_SUSPICIOUS_PATTERNS = re.compile(
    r"(-enc|-encodedcommand|-e\s+[A-Za-z0-9+/]{20})"
    r"|(iex\s*\(|invoke-expression)"
    r"|(downloadstring|downloadfile|webclient)"
    r"|(-nop|-noprofile.*-w.*hidden|-windowstyle\s+hidden)"
    r"|(bypass.*executionpolicy|executionpolicy.*bypass)",
    re.IGNORECASE,
)


class SuspiciousCommandLineDetector(BaseDetector):
    name = "Suspicious Command-Line"
    severity = "high"
    mitre_tactic = "execution"
    mitre_technique_id = "T1059.001"
    mitre_technique_name = "PowerShell"

    def describe(self) -> str:
        return "Flags PowerShell encoded commands, download cradles, hidden windows, bypass flags."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_sysmon(event, "1"):
            return None
        ed      = _ed(event)
        image   = _image(ed)
        cmdline = (getattr(ed, "CommandLine", None) or "")
        if image not in ("powershell.exe", "pwsh.exe"):
            return None
        if _PS_SUSPICIOUS_PATTERNS.search(cmdline):
            return self._hit(f"Suspicious PS flag/pattern in: {cmdline[:200]}")
        return None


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
        cmdline = getattr(ed, "CommandLine", None) or ""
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


# ===========================================================================
# PROCESS INJECTION  (Sysmon EID 8 + EID 10)
# ===========================================================================

_SENSITIVE_TARGETS = {
    "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe",
    "svchost.exe", "explorer.exe",
}
_DUMP_ACCESS   = {0x1F0FFF, 0x1FFFFF, 0x0410, 0x0010}
_INJECT_ACCESS = {0x1F0FFF, 0x1FFFFF, 0x0800, 0x0028, 0x001F}


class RemoteThreadInjectionDetector(BaseDetector):
    name = "Remote Thread Injection"
    severity = "critical"
    mitre_tactic = "defense-evasion"
    mitre_technique_id = "T1055.003"
    mitre_technique_name = "Thread Execution Hijacking"

    def describe(self) -> str:
        return "Detects CreateRemoteThread into sensitive processes (Sysmon EID 8)."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_sysmon(event, "8"):
            return None
        ed     = _ed(event)
        target = (getattr(ed, "TargetImage", None) or "").lower().split("\\")[-1]
        src    = _image(ed)
        if target in _SENSITIVE_TARGETS:
            return self._hit(f"{src} injected thread into {target}")
        return None

class LsassDumpDetector(BaseDetector):
    name = "LSASS Access / Credential Dump"
    severity = "critical"
    mitre_tactic = "credential-access"
    mitre_technique_id = "T1003.001"
    mitre_technique_name = "LSASS Memory"

    def describe(self) -> str:
        return "Detects process opening lsass.exe with read/dump access (Sysmon EID 10)."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_sysmon(event, "10"):
            return None
        ed     = _ed(event)
        target = (getattr(ed, "TargetImage", None) or "").lower()
        src    = _image(ed)
        if "lsass.exe" not in target:
            return None
        access_raw = getattr(ed, "GrantedAccess", None) or ""
        try:
            access = int(access_raw, 16) if str(access_raw).startswith("0x") else int(access_raw)
        except (ValueError, TypeError):
            access = 0
        if access in _DUMP_ACCESS or (access & 0x0010):
            return self._hit(
                f"{src} opened lsass.exe with GrantedAccess={access_raw} — possible credential dump"
            )
        return None


# ===========================================================================
# FILE SYSTEM  (Sysmon EID 11 — FileCreate)
# ===========================================================================

_EXEC_EXTENSIONS = re.compile(
    r"\.(exe|dll|bat|cmd|vbs|ps1|js|hta|scr|pif|cpl|msi|jar|lnk)$",
    re.IGNORECASE,
)
_STARTUP_DIRS = re.compile(
    r"(\\start menu\\programs\\startup"
    r"|\\appdata\\roaming\\microsoft\\windows\\start menu"
    r"|\\windows\\system32\\drivers"
    r"|\\windows\\syswow64\\drivers"
    r"|\\windows\\tasks)",
    re.IGNORECASE,
)


class SuspiciousFileWriteDetector(BaseDetector):
    name = "Suspicious File Write"
    severity = "high"
    mitre_tactic = "persistence"
    mitre_technique_id = "T1105"
    mitre_technique_name = "Ingress Tool Transfer"

    def describe(self) -> str:
        return "Flags executables written to startup, driver, or task directories (Sysmon EID 11)."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_sysmon(event, "11"):
            return None
        ed     = _ed(event)
        target = (getattr(ed, "TargetFilename", None) or "").lower()
        if _EXEC_EXTENSIONS.search(target) and _STARTUP_DIRS.search(target):
            return self._hit(f"Executable written to startup/driver path: {target}")
        return None


# ===========================================================================
# REGISTRY  (Sysmon EID 12/13 — Registry)
# ===========================================================================

_PERSISTENCE_KEYS = re.compile(
    r"(\\currentversion\\run\b"
    r"|\\currentversion\\runonce\b"
    r"|\\currentversion\\runservices\b"
    r"|\\policies\\explorer\\run\b"
    r"|\\winlogon\\userinit"
    r"|\\winlogon\\shell"
    r"|\\currentversion\\image file execution options\\)",
    re.IGNORECASE,
)


class RegistryPersistenceDetector(BaseDetector):
    name = "Registry Persistence"
    severity = "high"
    mitre_tactic = "persistence"
    mitre_technique_id = "T1547.001"
    mitre_technique_name = "Registry Run Keys / Startup Folder"

    def describe(self) -> str:
        return "Detects writes to Run / RunOnce / Winlogon keys (Sysmon EID 12/13)."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not (getattr(event, "event_type", "") == "sysmon"
                and str(getattr(event, "event_id", "")) in ("12", "13")):
            return None
        ed      = _ed(event)
        reg_key = (getattr(ed, "TargetObject", None) or "").lower()
        if _PERSISTENCE_KEYS.search(reg_key):
            details = getattr(ed, "Details", None) or ""
            return self._hit(f"Write to persistence key: {reg_key} = {details}")
        return None


# ===========================================================================
# DEFENSE EVASION
# ===========================================================================

_DEFENDER_CMDLINES = re.compile(
    r"(set-mppreference.*disable"
    r"|add-mppreference.*exclusion"
    r"|disablerealtimemonitoring"
    r"|disablebehaviormonitoring"
    r"|disableioavprotection"
    r"|disablescriptscanning)",
    re.IGNORECASE,
)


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
        image   = _image(ed)
        cmdline = (getattr(ed, "CommandLine", None) or "").lower()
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


class FirewallTamperingDetector(BaseDetector):
    name = "Firewall Tampering"
    severity = "high"
    mitre_tactic = "defense-evasion"
    mitre_technique_id = "T1562.004"
    mitre_technique_name = "Disable or Modify System Firewall"

    def describe(self) -> str:
        return "Detects netsh / PowerShell commands that disable or weaken the Windows firewall."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_sysmon(event, "1"):
            return None
        ed      = _ed(event)
        cmdline = (getattr(ed, "CommandLine", None) or "").lower()
        if _FIREWALL_CMDLINES.search(cmdline):
            return self._hit(f"Firewall tamper command: {cmdline[:200]}")
        return None


# ===========================================================================
# Full detector list — used by the pipeline (excludes TungTungVirusDetector
# which needs a notifier instance injected at pipeline init time)
# ===========================================================================

ALL_DETECTORS: List[BaseDetector] = [
    # Network
    C2PortDetector(),
    ProtocolMismatchDetector(),
    SuspiciousDNSDetector(),
    SuspiciousParentChildDetector(),
    LolbinDetector(),
    SuspiciousExecutionPathDetector(),
    SystemProcessSpoofDetector(),
    SuspiciousCommandLineDetector(),
    ObfuscatedCommandLineDetector(),
    RemoteThreadInjectionDetector(),
    LsassDumpDetector(),
    SuspiciousFileWriteDetector(),
    RegistryPersistenceDetector(),
    DefenderTamperingDetector(),
    FirewallTamperingDetector(),
    DummyAnomalyDetector(),
]