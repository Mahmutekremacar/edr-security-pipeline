import re
from typing import Optional

from schemas.logs import PolymorphicLogEvent
from detection.base import BaseDetector, _is_sysmon, _ed
from detection.factory import DetectorFactory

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


@DetectorFactory.register
class SuspiciousFileWriteDetector(BaseDetector):
    name = "Suspicious File Write"
    severity = "high"
    mitre_tactic = "persistence"
    mitre_technique_id = "T1105"
    mitre_technique_name = "Ingress Tool Transfer"

    def describe(self) -> str:
        return "Flags executables written to startup, driver, or task directories."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_sysmon(event, "11"):
            return None
        ed     = _ed(event)
        if not ed:
            return None
            
        target = (getattr(ed, "TargetFilename", None) or "").lower()
        if _EXEC_EXTENSIONS.search(target) and _STARTUP_DIRS.search(target):
            return self._hit(f"Executable written to startup/driver path: {target}")
        return None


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


@DetectorFactory.register
class RegistryPersistenceDetector(BaseDetector):
    name = "Registry Persistence"
    severity = "high"
    mitre_tactic = "persistence"
    mitre_technique_id = "T1547.001"
    mitre_technique_name = "Registry Run Keys / Startup Folder"

    def describe(self) -> str:
        return "Detects writes to Run / RunOnce / Winlogon keys."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not (getattr(event, "event_type", "") == "sysmon"
                and str(getattr(event, "event_id", "")) in ("12", "13")):
            return None
        ed      = _ed(event)
        if not ed:
            return None
            
        reg_key = (getattr(ed, "TargetObject", None) or "").lower()
        if _PERSISTENCE_KEYS.search(reg_key):
            details = getattr(ed, "Details", None) or ""
            return self._hit(f"Write to persistence key: {reg_key} = {details}")
        return None