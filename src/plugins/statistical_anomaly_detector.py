"""
Statistical Anomaly Detection Plugin for the EDR Framework.

This plugin implements a simple statistical anomaly detector that flags
suspicious network traffic and memory activity based on predefined thresholds.
"""

from typing import Union
from datetime import datetime
from models import NetworkTrafficEvent, MemoryActivityEvent, DetectionResult
from plugins.base_plugin import DetectionPlugin


class StatisticalAnomalyDetector(DetectionPlugin):
    """
    A simple statistical anomaly detector plugin.

    This plugin uses predefined thresholds to detect anomalies:
    - Network Traffic: Flags connections to suspicious ports (e.g., 4444)
    - Memory Activity: Flags processes using excessive memory

    This is a basic implementation suitable for Sprint 1 prototyping.
    More sophisticated statistical models can be added later.
    """

    # Suspicious ports that may indicate malicious activity
    SUSPICIOUS_PORTS = {
        4444,  # Metasploit default
        5555,  # ADB (Android Debug Bridge)
        6666,  # IRC
        8888,  # Alternative HTTP
        9999,  # Urchin
        31337,  # Back Orifice
    }

    # Memory thresholds (in MB)
    MEMORY_WARNING_THRESHOLD = 500  # 500 MB
    MEMORY_CRITICAL_THRESHOLD = 1000  # 1000 MB

    def __init__(self):
        """Initialize the Statistical Anomaly Detector plugin."""
        super().__init__(
            name="Statistical Anomaly Detector",
            version="1.0"
        )

    def analyze(self, event: Union[NetworkTrafficEvent, MemoryActivityEvent]) -> DetectionResult:
        """
        Analyze an event for statistical anomalies.

        Args:
            event: The telemetry event to analyze

        Returns:
            DetectionResult: The analysis result
        """
        if isinstance(event, NetworkTrafficEvent):
            return self._analyze_network_traffic(event)
        elif isinstance(event, MemoryActivityEvent):
            return self._analyze_memory_activity(event)
        else:
            return DetectionResult(
                plugin_name=self.name,
                is_anomalous=False,
                reason="Unknown event type",
                confidence=0.0
            )

    def _analyze_network_traffic(self, event: NetworkTrafficEvent) -> DetectionResult:
        """
        Analyze network traffic events for anomalies.

        Checks for:
        - Connections to suspicious ports
        - Unusual protocol combinations

        Args:
            event: Network traffic event

        Returns:
            DetectionResult: Analysis result
        """
        anomalies = []
        confidence = 0.0

        # Check for suspicious destination port
        if event.destination_port in self.SUSPICIOUS_PORTS:
            anomalies.append(
                f"Connection to suspicious port {event.destination_port}"
            )
            confidence = 0.8

        # Check for unusual port ranges
        if event.destination_port < 1024 and event.destination_port not in [80, 443, 22]:
            anomalies.append(
                f"Connection to privileged port {event.destination_port}"
            )
            confidence = max(confidence, 0.6)

        # Check for high volume data transfer (potential data exfiltration)
        if event.bytes_sent > 1000000:  # > 1 MB
            anomalies.append(
                f"Large data transfer detected: {event.bytes_sent} bytes"
            )
            confidence = max(confidence, 0.5)

        is_anomalous = len(anomalies) > 0
        reason = "; ".join(anomalies) if anomalies else "No anomalies detected"

        return DetectionResult(
            plugin_name=self.name,
            is_anomalous=is_anomalous,
            severity=self._get_severity(is_anomalous, confidence),
            reason=reason,
            confidence=confidence,
            timestamp=datetime.utcnow()
        )

    def _analyze_memory_activity(self, event: MemoryActivityEvent) -> DetectionResult:
        """
        Analyze memory activity events for anomalies.

        Checks for:
        - Excessive memory usage
        - Suspicious process names

        Args:
            event: Memory activity event

        Returns:
            DetectionResult: Analysis result
        """
        anomalies = []
        confidence = 0.0

        # Check for critical memory usage
        if event.memory_usage_mb > self.MEMORY_CRITICAL_THRESHOLD:
            anomalies.append(
                f"Critical memory usage: {event.memory_usage_mb} MB "
                f"(threshold: {self.MEMORY_CRITICAL_THRESHOLD} MB)"
            )
            confidence = 0.9

        # Check for warning-level memory usage
        elif event.memory_usage_mb > self.MEMORY_WARNING_THRESHOLD:
            anomalies.append(
                f"High memory usage: {event.memory_usage_mb} MB "
                f"(threshold: {self.MEMORY_WARNING_THRESHOLD} MB)"
            )
            confidence = 0.6

        # Check for suspicious process names (simple heuristic)
        suspicious_keywords = ["malware", "virus", "trojan", "ransomware", "exploit"]
        if any(keyword in event.process_name.lower() for keyword in suspicious_keywords):
            anomalies.append(
                f"Suspicious process name detected: {event.process_name}"
            )
            confidence = max(confidence, 0.8)

        is_anomalous = len(anomalies) > 0
        reason = "; ".join(anomalies) if anomalies else "No anomalies detected"

        return DetectionResult(
            plugin_name=self.name,
            is_anomalous=is_anomalous,
            severity=self._get_severity(is_anomalous, confidence),
            reason=reason,
            confidence=confidence,
            timestamp=datetime.utcnow()
        )

    @staticmethod
    def _get_severity(is_anomalous: bool, confidence: float) -> str:
        """
        Determine severity level based on anomaly status and confidence.

        Args:
            is_anomalous: Whether an anomaly was detected
            confidence: Confidence score (0.0 to 1.0)

        Returns:
            str: Severity level
        """
        if not is_anomalous:
            return "low"

        if confidence >= 0.9:
            return "critical"
        elif confidence >= 0.7:
            return "high"
        elif confidence >= 0.5:
            return "medium"
        else:
            return "low"
