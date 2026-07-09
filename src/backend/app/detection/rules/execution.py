import re
from typing import List, Optional

from schemas.logs import PolymorphicLogEvent
from detection.base import BaseDetector, _is_sysmon, _ed, _image, _cmdline
from detection.factory import DetectorFactory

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


@DetectorFactory.register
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
        if not ed:
            return None
            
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


@DetectorFactory.register
class LolbinDetector(BaseDetector):
    name = "LOLBIN Abuse Detector"
    severity = "high"
    mitre_tactic = "defense-evasion" # Often overlaps with execution
    mitre_technique_id = "T1218"
    mitre_technique_name = "System Binary Proxy Execution"

    def describe(self) -> str:
        return "Detects living-off-the-land binary abuse."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_sysmon(event, "1"):
            return None
        ed      = _ed(event)
        if not ed:
            return None
            
        image   = _image(ed)
        cmdline = _cmdline(ed)
        for binary, pattern, severity, desc in _LOLBIN_COMPILED:
            if image == binary and pattern.search(cmdline):
                return self._hit(f"{desc} | cmd: {cmdline[:200]}", severity=severity)
        return None