from typing import Optional

from schemas.logs import PolymorphicLogEvent
from detection.base import BaseDetector, _ed
from detection.factory import DetectorFactory
# Import C2_PORTS from our new modular file
from detection.rules.command_and_control import C2_PORTS


@DetectorFactory.register
class TungTungVirusDetector(BaseDetector):
    name = "TungTung Virus Detector"
    severity = "very high"

    def describe(self) -> str:
        return "A basic placeholder detector that flags traffic to specific IPs."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if event.event_type == "sysmon" and event.event_id == "3":
            ed_dict = event.EventData.model_dump() if event.EventData else {}
            for event_name, event_value in ed_dict.items():
                if event_name == "DestinationIp" and event_value == "137.226.107.60":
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


@DetectorFactory.register
class DummyAnomalyDetector(BaseDetector):
    name = "Dummy Anomaly Detector"
    severity = "low"
    mitre_technique_id = "T1071"

    def describe(self) -> str:
        return "A basic placeholder detector that flags traffic to port 4444."

    def analyze(self, event: PolymorphicLogEvent) -> Optional[str]:
        if getattr(event, "event_type", "") == "network":
            if str(getattr(event, "dest_port", "")) == "4444":
                return self._hit(
                    f"Suspicious network traffic to port 4444 from {getattr(event, 'source_ip', 'unknown')}",
                    severity="low",
                )
        elif getattr(event, "event_type", "") == "sysmon":
            if str(getattr(event, "event_id", "")) == "3" and getattr(event, "EventData", None):
                dest_port = getattr(event.EventData, "DestinationPort", None)
                if str(dest_port) == "4444":
                    return self._hit("Sysmon EID-3: outbound port 4444", severity="low")
        return None


@DetectorFactory.register
class NetworkTrafficDetector(BaseDetector):
    """Legacy name kept for backward-compatibility (tests import this)."""
    name = "Network Traffic & Protocol Anomaly Detector"
    severity = "high"
    mitre_tactic = "command-and-control"
    mitre_technique_id = "T1071"
    mitre_technique_name = "Application Layer Protocol"

    def describe(self) -> str:
        return "Legacy detector for known C2 ports."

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
            return self._hit(f"Outbound connection to C2 port {dest_port} from {source_ip}.")
            
        return None