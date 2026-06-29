import ipaddress
from abc import ABC, abstractmethod
from typing import Optional, Any

from schemas.logs import PolymorphicLogEvent
from detection.notifications import notifications


class BaseDetector(ABC):
    name: str = "unnamed"
    severity: str = "medium"
    mitre_tactic: str = "unknown"
    mitre_technique_id: str = ""
    mitre_technique_name: str = ""

    def __init__(self, notifier: notifications = None):

        self.notifier = notifier

    @abstractmethod
    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        """Return a formatted alert string on a hit, None otherwise."""
        pass

    @abstractmethod
    def describe(self) -> str:
        """One-line description of this detector."""
        pass

    def _hit(self, message: str, severity: Optional[str] = None) -> str:
        sev = (severity or self.severity).upper()
        tech = f"[{self.mitre_technique_id}] " if self.mitre_technique_id else ""
        return f"[{sev}] {tech}{self.name}: {message}"


# ===========================================================================
# SHARED HELPERS
# ===========================================================================

def _is_sysmon(event: PolymorphicLogEvent, eid: str) -> bool:
    return (
        getattr(event, "event_type", "") == "sysmon" 
        and str(getattr(event, "event_id", "")) == eid
    )


def _ed(event: PolymorphicLogEvent) -> Any:
    """Return Pydantic EventData objects safely."""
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