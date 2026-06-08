"""
EDR Detection Rules
===================
All detectors inherit BaseDetector and return a hit-dict on a match:
    {"detector": str, "severity": str, "message": str}
or None when the event is clean.

Severity levels: low | medium | high | critical
"""

from __future__ import annotations

import ipaddress
import re
from abc import ABC, abstractmethod
from typing import Dict, List, Optional

from schemas.logs import PolymorphicLogEvent


# ===========================================================================
# Shared helpers
# ===========================================================================

def _safe_int(value) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def is_private_ip(ip_str: str) -> bool:
    if not ip_str:
        return False
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return False


def _ed(event: PolymorphicLogEvent) -> dict:
    """Return EventData dict from a sysmon event, or empty dict."""
    return getattr(event, "EventData", None) or {}


def _image(ed: dict) -> str:
    """Lowercase basename of the Image field."""
    img = (ed.get("Image") or "").lower()
    return img.split("\\")[-1]


def _cmdline(ed: dict) -> str:
    return (ed.get("CommandLine") or "").lower()


def _parent_image(ed: dict) -> str:
    pi = (ed.get("ParentImage") or "").lower()
    return pi.split("\\")[-1]


def _is_sysmon(event: PolymorphicLogEvent, eid: str) -> bool:
    return event.event_type == "sysmon" and str(getattr(event, "event_id", "")) == eid


# ===========================================================================
# Base
# ===========================================================================

class BaseDetector(ABC):
    name: str = "unnamed"
    severity: str = "medium"
    # MITRE ATT&CK — override in each subclass
    mitre_tactic: str = "unknown"
    mitre_technique_id: str = ""      # e.g. "T1059.001"
    mitre_technique_name: str = ""    # e.g. "PowerShell"

    @abstractmethod
    def analyze(self, event: PolymorphicLogEvent) -> Optional[Dict]:
        """Return a hit-dict or None."""

    @abstractmethod
    def describe(self) -> str:
        """One-line description of this detector."""

    def _hit(self, message: str, severity: Optional[str] = None) -> Dict:
        return {
            "detector": self.name,
            "severity": severity or self.severity,
            "message": message,
            "mitre_tactic": self.mitre_tactic,
            "mitre_technique_id": self.mitre_technique_id,
            "mitre_technique_name": self.mitre_technique_name,
        }


# ===========================================================================
# NETWORK detectors
# ===========================================================================

# Known C2 / RAT / metasploit default ports
C2_PORTS = {
    4444, 4445,           # Metasploit default
    1337, 31337,          # classic hacker ports
    9001, 9030,           # Tor
    6666, 6667, 6668,     # IRC-based malware
    1234, 12345,          # common RAT defaults
    8888, 8889,           # common reverse shells
    2222, 2223,           # alt SSH / backdoors
    5555,                 # Android ADB / misc RATs
    7777,                 # misc RATs
    65535,                # boundary abuse
}

STANDARD_WEB_PORTS = {80, 443, 8080, 8443, 8000, 3000}

# Domains commonly abused for C2 / DNS tunnelling
_SUSPICIOUS_DNS_PATTERNS = re.compile(
    r"(\.onion$"
    r"|\.bit$"
    r"|dyndns\."
    r"|no-ip\."
    r"|ddns\."
    r"|hopto\."
    r"|servebeer\."
    r"|zapto\."
    r"|chickenkiller\."
    r"|sytes\.net"
    r"|myftp\.biz"
    r")",
    re.IGNORECASE,
)

# DGA heuristic: hostname label longer than 20 chars with high entropy-ish look
_DGA_LABEL = re.compile(r"(?:^|\.)([a-z0-9]{20,})(?:\.|$)", re.IGNORECASE)


class C2PortDetector(BaseDetector):
    name = "C2 Port Detector"
    severity = "high"
    mitre_tactic = "command-and-control"
    mitre_technique_id = "T1071"
    mitre_technique_name = "Application Layer Protocol"

    def describe(self) -> str:
        return "Flags outbound connections to known C2 / RAT default ports."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[Dict]:
        port = None
        src = None
        dst = None
        image = None

        if event.event_type == "network":
            port  = _safe_int(getattr(event, "dest_port", None))
            src   = getattr(event, "source_ip", None)
            dst   = getattr(event, "dest_ip", None)

        elif _is_sysmon(event, "3"):
            ed    = _ed(event)
            port  = _safe_int(ed.get("DestinationPort"))
            src   = ed.get("SourceIp")
            dst   = ed.get("DestinationIp")
            image = _image(ed)

        if port and port in C2_PORTS:
            proc = f" [{image}]" if image else ""
            return self._hit(f"Outbound connection to C2 port {port} from {src} → {dst}{proc}")
        return None


class ProtocolMismatchDetector(BaseDetector):
    name = "Protocol Mismatch Detector"
    severity = "medium"
    mitre_tactic = "command-and-control"
    mitre_technique_id = "T1571"
    mitre_technique_name = "Non-Standard Port"

    def describe(self) -> str:
        return "Internal host connecting to external IP on a non-standard port."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[Dict]:
        port = src = dst = None

        if event.event_type == "network":
            port = _safe_int(getattr(event, "dest_port", None))
            src  = getattr(event, "source_ip", None)
            dst  = getattr(event, "dest_ip", None)
        elif _is_sysmon(event, "3"):
            ed   = _ed(event)
            port = _safe_int(ed.get("DestinationPort"))
            src  = ed.get("SourceIp")
            dst  = ed.get("DestinationIp")

        if not all([port, src, dst]):
            return None
        if port in STANDARD_WEB_PORTS or port in C2_PORTS:
            return None   # handled by other detectors
        if is_private_ip(src) and not is_private_ip(dst):
            return self._hit(f"Internal {src} → external {dst}:{port} (non-standard port)")
        return None


class SuspiciousDNSDetector(BaseDetector):
    """Sysmon EID 22 — DNS query events."""
    name = "Suspicious DNS Query"
    severity = "medium"
    mitre_tactic = "command-and-control"
    mitre_technique_id = "T1071.004"
    mitre_technique_name = "DNS"

    def describe(self) -> str:
        return "Detects DNS queries to DynDNS/no-ip C2 providers and DGA-like hostnames."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[Dict]:
        if not _is_sysmon(event, "22"):
            return None
        ed      = _ed(event)
        query   = (ed.get("QueryName") or "").lower()
        image   = _image(ed)

        if not query:
            return None

        if _SUSPICIOUS_DNS_PATTERNS.search(query):
            return self._hit(f"{image} queried suspicious domain: {query}")

        if _DGA_LABEL.search(query):
            return self._hit(
                f"{image} queried possible DGA domain: {query}",
                severity="low",
            )
        return None


# ===========================================================================
# PROCESS CREATION detectors  (Sysmon EID 1)
# ===========================================================================

# Office apps that should never spawn shells
_OFFICE_PARENTS = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
    "onenote.exe", "visio.exe", "access.exe", "publisher.exe",
    "msaccess.exe",
}

# Shells / script hosts that are suspicious children of office apps
_SHELL_CHILDREN = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe",
    "cscript.exe", "mshta.exe", "wmic.exe", "certutil.exe",
    "regsvr32.exe", "rundll32.exe", "msiexec.exe", "installutil.exe",
}

# Browsers that should never spawn shells
_BROWSER_PARENTS = {
    "chrome.exe", "firefox.exe", "msedge.exe", "iexplore.exe",
    "opera.exe", "brave.exe",
}

# PDF readers
_PDF_PARENTS = {"acrord32.exe", "acrobat.exe", "foxit reader.exe", "sumatra pdf.exe"}


class SuspiciousParentChildDetector(BaseDetector):
    name = "Suspicious Parent-Child Process"
    severity = "high"
    mitre_tactic = "execution"
    mitre_technique_id = "T1204.002"
    mitre_technique_name = "Malicious File"

    def describe(self) -> str:
        return "Detects shell/script interpreter spawned by Office, browser, or PDF reader."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[Dict]:
        if not _is_sysmon(event, "1"):
            return None
        ed     = _ed(event)
        parent = _parent_image(ed)
        child  = _image(ed)

        if parent in _OFFICE_PARENTS and child in _SHELL_CHILDREN:
            return self._hit(
                f"Office app {parent} spawned {child} — possible macro/phishing execution",
                severity="critical",
            )
        if parent in _BROWSER_PARENTS and child in _SHELL_CHILDREN:
            return self._hit(
                f"Browser {parent} spawned {child} — possible drive-by download",
                severity="high",
            )
        if parent in _PDF_PARENTS and child in _SHELL_CHILDREN:
            return self._hit(
                f"PDF reader {parent} spawned {child} — possible malicious PDF",
                severity="high",
            )
        return None


# LOLBINs and their suspicious usage indicators
_LOLBIN_RULES: List[tuple] = [
    # (binary, cmdline_pattern, severity, description)
    ("certutil.exe",   r"-urlcache|-decode|-encode",         "high",   "certutil used for download or encoding"),
    ("mshta.exe",      r"http[s]?://|vbscript:|javascript:",  "high",   "mshta executing remote/inline script"),
    ("regsvr32.exe",   r"/s.*scrobj|http[s]?://",             "high",   "regsvr32 squiblydoo / remote COM object"),
    ("rundll32.exe",   r"javascript:|vbscript:|http[s]?://|shell32",    "high",   "rundll32 executing script or remote payload"),
    ("wmic.exe",       r"process call create|os get|shadow",  "high",   "wmic lateral movement or shadow copy tampering"),
    ("msiexec.exe",    r"http[s]?://|/q.*http",               "high",   "msiexec installing remote package"),
    ("installutil.exe",r".",                                   "high",   "installutil AppDomain bypass"),
    ("cmstp.exe",      r".",                                   "high",   "cmstp UAC bypass / code exec"),
    ("presentationhost.exe", r".",                             "medium", "presentationhost LOLBIN execution"),
    ("odbcconf.exe",   r"regsvr|dll",                          "high",   "odbcconf DLL registration abuse"),
    ("pcalua.exe",     r".",                                   "medium", "pcalua LOLBIN execution"),
    ("forfiles.exe",   r"/c.*cmd|/c.*powershell",              "medium", "forfiles spawning shell"),
    ("scriptrunner.exe", r".",                                 "medium", "scriptrunner LOLBIN execution"),
    ("syncappvpublishingserver.exe", r".",                     "medium", "AppV LOLBIN PowerShell bypass"),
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

    def analyze(self, event: PolymorphicLogEvent) -> Optional[Dict]:
        if not _is_sysmon(event, "1"):
            return None
        ed      = _ed(event)
        image   = _image(ed)
        cmdline = _cmdline(ed)

        for binary, pattern, severity, desc in _LOLBIN_COMPILED:
            if image == binary and pattern.search(cmdline):
                return self._hit(
                    f"{desc} | cmd: {cmdline[:200]}",
                    severity=severity,
                )
        return None


# Directories that legitimate software rarely executes from
_SUSPICIOUS_DIRS = re.compile(
    r"(\\temp\\|\\tmp\\|\\appdata\\local\\temp\\"
    r"|\\appdata\\roaming\\"
    r"|\\programdata\\"
    r"|\\users\\public\\"
    r"|\\recycle\\"
    r"|\\windows\\temp\\"
    r")",
    re.IGNORECASE,
)

_DOUBLE_EXTENSION = re.compile(r"\.(pdf|doc|docx|xls|xlsx|jpg|png)\.(exe|bat|vbs|ps1|js)$", re.IGNORECASE)


class SuspiciousExecutionPathDetector(BaseDetector):
    name = "Suspicious Execution Path"
    severity = "high"
    mitre_tactic = "defense-evasion"
    mitre_technique_id = "T1036.005"
    mitre_technique_name = "Match Legitimate Name or Location"

    def describe(self) -> str:
        return "Process launched from a user-writable or temp directory."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[Dict]:
        if not _is_sysmon(event, "1"):
            return None
        ed    = _ed(event)
        image = (ed.get("Image") or "").lower()

        if _DOUBLE_EXTENSION.search(image):
            return self._hit(
                f"Double-extension executable: {image}",
                severity="critical",
            )
        if _SUSPICIOUS_DIRS.search(image):
            return self._hit(f"Process launched from suspicious path: {image}")
        return None


class SystemProcessSpoofDetector(BaseDetector):
    """
    Detects system binaries running from unexpected locations.
    e.g.  svchost.exe outside C:\\Windows\\System32.
    """
    name = "System Process Spoof Detector"
    severity = "critical"
    mitre_tactic = "defense-evasion"
    mitre_technique_id = "T1036.005"
    mitre_technique_name = "Match Legitimate Name or Location"

    _SYSTEM32_PROCS = {
        "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe",
        "services.exe", "smss.exe", "wininit.exe", "spoolsv.exe",
        "taskhost.exe", "taskhostw.exe",
    }
    _LEGIT_PATHS = re.compile(r"^c:\\windows\\(system32|syswow64|sysnative)\\", re.IGNORECASE)

    def describe(self) -> str:
        return "System binary (svchost, lsass, …) running outside System32."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[Dict]:
        if not _is_sysmon(event, "1"):
            return None
        ed    = _ed(event)
        image = (ed.get("Image") or "").lower()
        name  = image.split("\\")[-1]

        if name in self._SYSTEM32_PROCS and not self._LEGIT_PATHS.match(image):
            return self._hit(f"System process {name} running from non-standard path: {image}")
        return None


# ===========================================================================
# COMMAND-LINE analysis  (Sysmon EID 1)
# ===========================================================================

class SuspiciousCommandLineDetector(BaseDetector):
    name = "Suspicious Command-Line"
    severity = "high"
    mitre_tactic = "execution"
    mitre_technique_id = "T1059.001"
    mitre_technique_name = "PowerShell"

    # Each entry: (regex, severity, label)
    _PATTERNS: List[tuple] = [
        # PowerShell evasion flags
        (re.compile(r"powershell.*(-exec(ution)?.*bypass|-nop(rofile)?|-w(indow)?.*hid(den)?|-e(nc(oded)?)?cmd|-e\s+[a-z0-9+/]{20})", re.IGNORECASE),
         "high", "PowerShell execution-policy bypass / hidden window / encoded command"),

        # Download cradles
        (re.compile(r"(downloadstring|downloadfile|invoke-webrequest|iwr\s|curl\s|wget\s|bitstransfer|start-bitstransfer)", re.IGNORECASE),
         "high", "PowerShell/shell download cradle"),

        # IEX / invoke-expression
        (re.compile(r"(iex\s*[\(\$]|invoke-expression)", re.IGNORECASE),
         "high", "Invoke-Expression (IEX) code execution"),

        # AMSI bypass
        (re.compile(r"(amsiutils|amsi\.dll|amsicontext|amsiscanstring|amsi.*bypass|reflection\.assembly.*load)", re.IGNORECASE),
         "critical", "AMSI bypass attempt"),

        # Credential harvesting
        (re.compile(r"(sekurlsa|logonpasswords|lsadump|mimikatz|procdump.*lsass|comsvcs.*minidump)", re.IGNORECASE),
         "critical", "Credential harvesting tool signature"),

        # Lateral movement
        (re.compile(r"(psexec|wmiexec|smbexec|dcomexec|atexec|winrm|invoke-command.*-computername)", re.IGNORECASE),
         "high", "Lateral movement tool"),

        # Shadow copy deletion (ransomware)
        (re.compile(r"(vssadmin.*delete|wmic.*shadowcopy.*delete|bcdedit.*(recoveryenabled|ignoreallfailures)|wbadmin.*delete)", re.IGNORECASE),
         "critical", "Shadow copy / backup deletion — likely ransomware"),

        # Netcat / reverse shell
        (re.compile(r"(nc\.exe.*-e|-e.*cmd|bash.*-i.*>.*\/dev\/tcp|ncat|pwncat)", re.IGNORECASE),
         "high", "Reverse shell / netcat invocation"),

        # Whoami / recon
        (re.compile(r"(whoami\s*/all|net\s+user\s*/domain|net\s+group.*domain|nltest|dsquery)", re.IGNORECASE),
         "medium", "Domain reconnaissance command"),

        # Scheduled task persistence
        (re.compile(r"(schtasks.*\/create|at\.exe\s+\d{2}:\d{2})", re.IGNORECASE),
         "medium", "Scheduled task creation"),

        # Registry run key persistence
        (re.compile(r"reg\s+(add|copy).*\\(run|runonce|currentversion\\run)", re.IGNORECASE),
         "high", "Registry Run-key persistence"),
    ]

    def describe(self) -> str:
        return "Matches command-line patterns for PowerShell abuse, download cradles, credential tools, and more."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[Dict]:
        if not _is_sysmon(event, "1"):
            return None
        cmdline = _cmdline(_ed(event))
        if not cmdline:
            return None

        for pattern, severity, label in self._PATTERNS:
            if pattern.search(cmdline):
                snippet = cmdline[:250]
                return self._hit(f"{label} | cmd: {snippet}", severity=severity)
        return None


class ObfuscatedCommandLineDetector(BaseDetector):
    name = "Obfuscated Command-Line"
    severity = "medium"
    mitre_tactic = "defense-evasion"
    mitre_technique_id = "T1027"
    mitre_technique_name = "Obfuscated Files or Information"

    # Chars commonly used in obfuscation: carets, backticks, excessive quotes
    _CARET_RE  = re.compile(r"(\^.){6,}")           # cmd.exe caret obfuscation
    _TICK_RE   = re.compile(r"(`[a-z]){4,}", re.IGNORECASE)   # PS backtick obfuscation
    _B64_RE    = re.compile(r"[A-Za-z0-9+/]{100,}={0,2}")     # base64 blob
    _CONCAT_RE = re.compile(r"(\+\s*[\"'][a-z]{1,3}[\"']\s*){4,}", re.IGNORECASE)  # string concat

    def describe(self) -> str:
        return "Heuristic: caret/backtick obfuscation, long base64 blobs, or heavy string concatenation."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[Dict]:
        if not _is_sysmon(event, "1"):
            return None
        ed      = _ed(event)
        cmdline = ed.get("CommandLine") or ""

        if len(cmdline) > 4096:
            return self._hit(f"Abnormally long command line ({len(cmdline)} chars)", severity="medium")
        if self._CARET_RE.search(cmdline):
            return self._hit("Caret-obfuscated command line detected", severity="medium")
        if self._TICK_RE.search(cmdline):
            return self._hit("Backtick-obfuscated PowerShell command line detected", severity="medium")
        if self._B64_RE.search(cmdline):
            return self._hit("Large base64 blob in command line", severity="medium")
        if self._CONCAT_RE.search(cmdline):
            return self._hit("Heavy string-concatenation obfuscation in command line", severity="low")
        return None


# ===========================================================================
# PROCESS INJECTION  (Sysmon EID 8 + EID 10)
# ===========================================================================

_SENSITIVE_TARGETS = {
    "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe",
    "svchost.exe", "explorer.exe", "taskmgr.exe",
}

# Access rights that indicate memory read / code injection into another process
# 0x1F0FFF = PROCESS_ALL_ACCESS, 0x1010 = VM_READ|CREATE_THREAD (common dump mask)
_DUMP_ACCESS  = {0x1F0FFF, 0x1FFFFF, 0x0410, 0x0010}
_INJECT_ACCESS = {0x1F0FFF, 0x1FFFFF, 0x0800, 0x0028, 0x001F}


class RemoteThreadInjectionDetector(BaseDetector):
    """Sysmon EID 8 — CreateRemoteThread."""
    name = "Remote Thread Injection"
    severity = "critical"
    mitre_tactic = "defense-evasion"
    mitre_technique_id = "T1055.003"
    mitre_technique_name = "Thread Execution Hijacking"

    def describe(self) -> str:
        return "CreateRemoteThread into a sensitive process (EID 8)."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[Dict]:
        if not _is_sysmon(event, "8"):
            return None
        ed      = _ed(event)
        src     = _image(ed)
        target  = (ed.get("TargetImage") or "").lower().split("\\")[-1]

        if target in _SENSITIVE_TARGETS:
            return self._hit(
                f"{src} injected remote thread into {target}",
                severity="critical",
            )
        # Any remote thread from a suspicious path is still noteworthy
        src_full = (ed.get("SourceImage") or "").lower()
        if _SUSPICIOUS_DIRS.search(src_full):
            return self._hit(
                f"Remote thread from suspicious path {src_full} → {target}",
                severity="high",
            )
        return None


class LsassDumpDetector(BaseDetector):
    """Sysmon EID 10 — ProcessAccess targeting lsass."""
    name = "LSASS Access / Credential Dump"
    severity = "critical"
    mitre_tactic = "credential-access"
    mitre_technique_id = "T1003.001"
    mitre_technique_name = "LSASS Memory"

    def describe(self) -> str:
        return "Detects process opening lsass.exe with read/dump access rights (EID 10)."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[Dict]:
        if not _is_sysmon(event, "10"):
            return None
        ed      = _ed(event)
        target  = (ed.get("TargetImage") or "").lower()
        src     = _image(ed)

        if "lsass.exe" not in target:
            return None

        access_raw = ed.get("GrantedAccess") or ""
        try:
            access = int(access_raw, 16) if access_raw.startswith("0x") else int(access_raw)
        except (ValueError, TypeError):
            access = 0

        if access in _DUMP_ACCESS or (access & 0x0010):
            return self._hit(
                f"{src} opened lsass.exe with GrantedAccess {access_raw} — possible credential dump"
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
    r"|\\windows\\tasks"
    r")",
    re.IGNORECASE,
)


class SuspiciousFileWriteDetector(BaseDetector):
    """Sysmon EID 11 — executable written to a suspicious location."""
    name = "Suspicious File Write"
    severity = "high"
    mitre_tactic = "persistence"
    mitre_technique_id = "T1105"
    mitre_technique_name = "Ingress Tool Transfer"

    def describe(self) -> str:
        return "Executable or script dropped in Temp, AppData, startup, or driver directory."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[Dict]:
        if not _is_sysmon(event, "11"):
            return None
        ed       = _ed(event)
        target   = (ed.get("TargetFilename") or "").lower()
        creator  = _image(ed)

        if not _EXEC_EXTENSIONS.search(target):
            return None

        if _STARTUP_DIRS.search(target):
            return self._hit(
                f"{creator} wrote executable to startup/driver path: {target}",
                severity="critical",
            )
        if _SUSPICIOUS_DIRS.search(target):
            return self._hit(
                f"{creator} dropped executable in user-writable directory: {target}"
            )
        return None


# ===========================================================================
# REGISTRY PERSISTENCE  (Sysmon EID 12 / 13)
# ===========================================================================

_PERSISTENCE_KEYS = re.compile(
    r"(\\currentversion\\run"
    r"|\\currentversion\\runonce"
    r"|\\currentversion\\runservices"
    r"|\\winlogon.*userinit"
    r"|\\winlogon.*shell"
    r"|\\policies\\explorer\\run"
    r"|\\currentversion\\explorer\\shellexecutehooks"
    r"|\\currentversion\\shell extensions"
    r"|\\environment.*comspec"
    r"|\\system\\currentcontrolset\\services"
    r"|\\system\\currentcontrolset\\control\\session manager.*bootexecute"
    r")",
    re.IGNORECASE,
)


class RegistryPersistenceDetector(BaseDetector):
    """Sysmon EID 12 (key create/delete) and EID 13 (value set)."""
    name = "Registry Persistence"
    severity = "high"
    mitre_tactic = "persistence"
    mitre_technique_id = "T1547.001"
    mitre_technique_name = "Registry Run Keys / Startup Folder"

    def describe(self) -> str:
        return "Write to Run keys, Winlogon, services, or other common persistence registry locations."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[Dict]:
        eid = str(getattr(event, "event_id", ""))
        if event.event_type != "sysmon" or eid not in ("12", "13"):
            return None
        ed     = _ed(event)
        key    = (ed.get("TargetObject") or "").lower()
        image  = _image(ed)

        if _PERSISTENCE_KEYS.search(key):
            details = ed.get("Details") or ""
            return self._hit(
                f"{image} modified persistence registry key: {key}"
                + (f" → {details[:100]}" if details else "")
            )
        return None


# ===========================================================================
# DEFENCE EVASION — misc
# ===========================================================================

class DefenderTamperingDetector(BaseDetector):
    """
    Sysmon EID 1: processes disabling Windows Defender / AV via PowerShell
    or sc.exe / reg.exe.
    """
    name = "AV / Defender Tampering"
    severity = "critical"
    mitre_tactic = "defense-evasion"
    mitre_technique_id = "T1562.001"
    mitre_technique_name = "Disable or Modify Tools"

    _PATTERNS = re.compile(
        r"(set-mppreference.*-disablerealtimemonitoring"
        r"|add-mppreference.*exclusion"
        r"|sc\s+(stop|delete|config)\s+(windefend|mssecflt|sense)"
        r"|reg.*\\windows defender.*disableantispyware"
        r"|taskkill.*windefend"
        r")",
        re.IGNORECASE,
    )

    def describe(self) -> str:
        return "Detects attempts to disable Windows Defender or antivirus."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[Dict]:
        if not _is_sysmon(event, "1"):
            return None
        cmdline = _cmdline(_ed(event))
        if self._PATTERNS.search(cmdline):
            return self._hit(f"AV/Defender tampering detected: {cmdline[:200]}")
        return None


class FirewallTamperingDetector(BaseDetector):
    """netsh / sc commands that modify firewall rules."""
    name = "Firewall Tampering"
    severity = "high"
    mitre_tactic = "defense-evasion"
    mitre_technique_id = "T1562.004"
    mitre_technique_name = "Disable or Modify System Firewall"

    _PATTERNS = re.compile(
        r"(netsh.*firewall.*(add|set|delete)"
        r"|netsh.*advfirewall.*(add|set|reset|delete)"
        r"|sc\s+(stop|delete)\s+mpssvc"
        r")",
        re.IGNORECASE,
    )

    def describe(self) -> str:
        return "Detects netsh / sc commands modifying or disabling the Windows Firewall."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[Dict]:
        if not _is_sysmon(event, "1"):
            return None
        cmdline = _cmdline(_ed(event))
        if self._PATTERNS.search(cmdline):
            return self._hit(f"Firewall rule modification: {cmdline[:200]}")
        return None


# ===========================================================================
# Exported list — consumed by pipeline_service.py
# ===========================================================================

ALL_DETECTORS: List[BaseDetector] = [
    # Network
    C2PortDetector(),
    ProtocolMismatchDetector(),
    SuspiciousDNSDetector(),
    # Process creation
    SuspiciousParentChildDetector(),
    LolbinDetector(),
    SuspiciousExecutionPathDetector(),
    SystemProcessSpoofDetector(),
    # Command-line
    SuspiciousCommandLineDetector(),
    ObfuscatedCommandLineDetector(),
    # Injection
    RemoteThreadInjectionDetector(),
    LsassDumpDetector(),
    # File
    SuspiciousFileWriteDetector(),
    # Registry
    RegistryPersistenceDetector(),
    # Defence evasion
    DefenderTamperingDetector(),
    FirewallTamperingDetector(),
]
