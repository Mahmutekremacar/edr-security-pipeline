import ipaddress
from abc import ABC, abstractmethod
from typing import Optional
from schemas.logs import PolymorphicLogEvent
from detection.notifications import notifications
import sys

class BaseDetector(ABC):
    name: str = "unnamed"
    severity: str = "medium"
    def __init__(self, notifier: notifications):
        self.notifier = notifier

    @abstractmethod
    def analyze(self, event) -> Optional[str]:
        """Analyze the event and return an alert string if malicious, else None."""
        pass

    @abstractmethod
    def describe(self) -> str:
        """Return a short description of what this detector does."""
        pass


class TungTungVirusDetector(BaseDetector):
    name = "TungTung Virus Detector"
    severity = "very high"
    
    
    def describe(self) -> str:
        return "A basic placeholder detector that flags traffic to port 4444."

    def analyze(self, event) -> Optional[str]:
        alert_msg = None
        if event.event_type == "sysmon" and event.event_id == "3":
            for event_name, event_value in event.EventData.items():
                if event_name == "DestinationIp" and event_value == "66.254.114.41":
                    self.notifier.get_notification()
        return None
   
    


class DummyAnomalyDetector(BaseDetector):
    name = "Dummy Anomaly Detector"
    severity = "low"


    def describe(self) -> str:
        
        return "A basic placeholder detector that flags traffic to port 4444."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        alert_msg = None
        if event.event_type == "network":
            if str(event.dest_port) == "4444":
                return f"[{self.severity.upper()}] Windows Alert: Suspicious network traffic to port 4444 from {event.source_ip}"

        elif event.event_type == "sysmon":
            # Sysmon EventId 3 -> Network Connection
            if str(event.event_id) == "3" and event.EventData:
                dest_port = event.EventData.get("DestinationPort")
                if str(dest_port) == "4444":
                    return f"[{self.severity.upper()}] Sysmon Alert: Port 4444"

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

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        dest_port = None
        source_ip = None
        dest_ip = None

        # 1. Safely extract data handling the Polymorphic model
        if getattr(event, "event_type", "") == "network":
            dest_port = getattr(event, "dest_port", None)
            source_ip = getattr(event, "source_ip", None)
            dest_ip = getattr(event, "dest_ip", None)

        elif getattr(event, "event_type", "") == "sysmon":
            # Sysmon EventId 3 -> Network Connection
            if str(getattr(event, "event_id", "")) == "3":
                # Handle cases where Pydantic dicts are accessed as attributes or dicts
                event_data = getattr(event, "EventData", {}) or getattr(event, "event_data", {})
                if event_data and isinstance(event_data, dict):
                    dest_port = event_data.get("DestinationPort")
                    source_ip = event_data.get("SourceIp")
                    dest_ip = event_data.get("DestinationIp")

        # If no port is found, this rule doesn't apply
        if dest_port is None:
            return None

        # 2. Normalize port to integer
        try:
            dest_port = int(dest_port)
        except ValueError:
            return None

        # 3. Rule A: C2 Blocklist
        if dest_port in C2_PORTS:
            return f"[{self.severity.upper()}] {self.name}: Outbound connection to C2 port {dest_port} from {source_ip}."

        # 4. Rule B: Protocol Mismatch (Internal -> External on non-standard port)
        if dest_port not in STANDARD_WEB_PORTS and source_ip and dest_ip:
            if is_private_ip(source_ip) and not is_private_ip(dest_ip):
                return f"[MEDIUM] {self.name}: Internal IP {source_ip} connected to External IP {dest_ip} on non-standard port {dest_port}."

        return None