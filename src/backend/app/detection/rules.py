import ipaddress
from abc import ABC, abstractmethod
from typing import Dict, Optional
from schemas.logs import PolymorphicLogEvent


class BaseDetector(ABC):
    name: str = "unnamed"
    severity: str = "medium"

    @abstractmethod
    def analyze(self, event: PolymorphicLogEvent) -> Optional[Dict]:
        """
        Analyze the event.  Returns a dict on a hit:
            {"detector": str, "severity": str, "message": str}
        Returns None when the event is clean.
        """
        pass

    @abstractmethod
    def describe(self) -> str:
        """Return a short description of what this detector does."""
        pass

    def _hit(self, message: str) -> Dict:
        return {"detector": self.name, "severity": self.severity, "message": message}


class DummyAnomalyDetector(BaseDetector):
    name = "Dummy Anomaly Detector"
    severity = "low"

    def describe(self) -> str:
        return "A basic placeholder detector that flags traffic to port 4444."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[Dict]:
        if event.event_type == "network":
            if str(event.dest_port) == "4444":
                return self._hit(f"Suspicious network traffic to port 4444 from {event.source_ip}")

        elif event.event_type == "sysmon":
            if str(event.event_id) == "3" and event.EventData:
                dest_port = event.EventData.get("DestinationPort")
                if str(dest_port) == "4444":
                    return self._hit("Sysmon network connection to port 4444")

        return None


# --- NEW IMPLEMENTATION: ISSUE 1 ---

C2_PORTS = {4444, 1337, 31337, 9001, 6666, 6667}
STANDARD_WEB_PORTS = {80, 443, 8080, 8443}


def is_private_ip(ip_str: str) -> bool:
    """Safely checks if an IP string belongs to an RFC-1918 private network."""
    if not ip_str:
        return False
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return False


class NetworkTrafficDetector(BaseDetector):
    name = "Network Traffic & Protocol Anomaly Detector"
    severity = "high"

    def describe(self) -> str:
        return "Detects connections to known C2 ports and suspicious internal-to-external traffic on non-standard ports."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[Dict]:
        dest_port = None
        source_ip = None
        dest_ip = None

        if getattr(event, "event_type", "") == "network":
            dest_port = getattr(event, "dest_port", None)
            source_ip = getattr(event, "source_ip", None)
            dest_ip = getattr(event, "dest_ip", None)

        elif getattr(event, "event_type", "") == "sysmon":
            if str(getattr(event, "event_id", "")) == "3":
                event_data = getattr(event, "EventData", {}) or getattr(event, "event_data", {})
                if event_data and isinstance(event_data, dict):
                    dest_port = event_data.get("DestinationPort")
                    source_ip = event_data.get("SourceIp")
                    dest_ip = event_data.get("DestinationIp")

        if dest_port is None:
            return None

        try:
            dest_port = int(dest_port)
        except (ValueError, TypeError):
            return None

        if dest_port in C2_PORTS:
            return self._hit(f"Outbound connection to C2 port {dest_port} from {source_ip}")

        if dest_port not in STANDARD_WEB_PORTS and source_ip and dest_ip:
            if is_private_ip(source_ip) and not is_private_ip(dest_ip):
                return {"detector": self.name, "severity": "medium",
                        "message": f"Internal {source_ip} → external {dest_ip}:{dest_port} (non-standard port)"}

        return None