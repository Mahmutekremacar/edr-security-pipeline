from typing import Optional

from schemas.logs import PolymorphicLogEvent
from detection.base import BaseDetector, _is_sysmon, _ed, _image
from detection.factory import DetectorFactory

_SENSITIVE_TARGETS = {
    "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe",
    "svchost.exe", "explorer.exe",
}
_DUMP_ACCESS   = {0x1F0FFF, 0x1FFFFF, 0x0410, 0x0010}
_INJECT_ACCESS = {0x1F0FFF, 0x1FFFFF, 0x0800, 0x0028, 0x001F}


@DetectorFactory.register
class RemoteThreadInjectionDetector(BaseDetector):
    name = "Remote Thread Injection"
    severity = "critical"
    mitre_tactic = "defense-evasion" # Also PrivEsc / CredAccess depending on target
    mitre_technique_id = "T1055.003"
    mitre_technique_name = "Thread Execution Hijacking"

    def describe(self) -> str:
        return "Detects CreateRemoteThread into sensitive processes."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_sysmon(event, "8"):
            return None
        ed     = _ed(event)
        if not ed:
            return None
            
        target = (getattr(ed, "TargetImage", None) or "").lower().split("\\")[-1]
        src    = _image(ed)
        if target in _SENSITIVE_TARGETS:
            return self._hit(f"{src} injected thread into {target}")
        return None


@DetectorFactory.register
class LsassDumpDetector(BaseDetector):
    name = "LSASS Access / Credential Dump"
    severity = "critical"
    mitre_tactic = "credential-access"
    mitre_technique_id = "T1003.001"
    mitre_technique_name = "LSASS Memory"

    def describe(self) -> str:
        return "Detects process opening lsass.exe with read/dump access."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_sysmon(event, "10"):
            return None
        ed     = _ed(event)
        if not ed:
            return None
            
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
                f"{src} opened lsass.exe with GrantedAccess={access_raw} - possible credential dump"
            )
        return None