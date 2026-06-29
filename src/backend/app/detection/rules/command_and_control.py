import re
from typing import Optional

from schemas.logs import PolymorphicLogEvent
from detection.base import BaseDetector, _is_sysmon, _ed, is_private_ip
from detection.factory import DetectorFactory

C2_PORTS = {4444, 1337, 31337, 9001, 6666, 6667, 6668, 9030,
            1234, 12345, 8888, 8889, 2222, 2223, 5555, 7777, 65535}
STANDARD_WEB_PORTS = {80, 443, 8080, 8443, 8000, 3000}


@DetectorFactory.register
class C2PortDetector(BaseDetector):
    name = "C2 Port Detector"
    severity = "high"
    mitre_tactic = "command-and-control"
    mitre_technique_id = "T1071"
    mitre_technique_name = "Application Layer Protocol"

    def describe(self) -> str:
        return "Flags outbound connections to known Command & Control default ports."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        dest_port = source_ip = None

        if getattr(event, "event_type", "") == "network":
            dest_port = getattr(event, "dest_port", None)
            source_ip = getattr(event, "source_ip", None)
        elif getattr(event, "event_type", "") == "sysmon":
            if str(getattr(event, "event_id", "")) == "3":
                ed = _ed(event)
                if ed:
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


@DetectorFactory.register
class ProtocolMismatchDetector(BaseDetector):
    name = "Protocol Mismatch Detector"
    severity = "medium"
    mitre_tactic = "command-and-control"
    mitre_technique_id = "T1571"
    mitre_technique_name = "Non-Standard Port"

    def describe(self) -> str:
        return "Detects internal to external traffic on non-standard ports."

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

        if not all([dest_port, source_ip, dest_ip]):
            return None
        try:
            dest_port = int(dest_port)
        except (ValueError, TypeError):
            return None

        if dest_port not in STANDARD_WEB_PORTS and is_private_ip(source_ip) and not is_private_ip(dest_ip):
            return self._hit(
                f"Internal {source_ip} -> External {dest_ip} on non-standard port {dest_port}"
            )
        return None


_SUSPICIOUS_DNS_PATTERNS = re.compile(
    r"(\.onion$|\.bit$|dyndns\.|no-ip\.|ddns\.|hopto\.|servebeer\.|zapto\."
    r"|chickenkiller\.|sytes\.net|myftp\.biz)",
    re.IGNORECASE,
)
_DGA_LABEL = re.compile(r"(?:^|\.)([a-z0-9]{20,})(?:\.|$)", re.IGNORECASE)


@DetectorFactory.register
class SuspiciousDNSDetector(BaseDetector):
    name = "Suspicious DNS Query"
    severity = "medium"
    mitre_tactic = "command-and-control"
    mitre_technique_id = "T1071.004"
    mitre_technique_name = "DNS"

    def describe(self) -> str:
        return "Flags DGA-like domains, dynamic-DNS providers, and .onion queries."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if not _is_sysmon(event, "22"):
            return None
        ed    = _ed(event)
        if not ed:
            return None
        query = (getattr(ed, "QueryName", None) or "").lower()
        if not query:
            return None
        if _SUSPICIOUS_DNS_PATTERNS.search(query):
            return self._hit(f"Suspicious DNS query: {query}")
        if _DGA_LABEL.search(query):
            return self._hit(f"Possible DGA domain: {query}", severity="medium")
        return None