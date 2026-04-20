# Data Models and Plugin Architecture

from pydantic import BaseModel, Field
from typing import Literal, Union
from abc import ABC, abstractmethod


# ==========================================
# 1. PYDANTIC DATA MODELS
# ==========================================

class NetworkLog(BaseModel):
    event_type: Literal["network"]
    source_ip: str
    dest_ip: str
    source_port: int
    dest_port: int
    protocol: str


class SystemLog(BaseModel):
    event_type: Literal["system"]
    process_name: str
    memory_usage_mb: float


# This union allows FastAPI to accept either payload automatically
LogEvent = Union[NetworkLog, SystemLog]


# ==========================================
# 2. MODULAR PLUGIN ARCHITECTURE
# ==========================================

class BaseDetector(ABC):
    """
    Abstract Base Class for all detection plugins.
    Future teams can inherit from this to build ML models or complex rules.
    """

    @abstractmethod
    def analyze(self, event: LogEvent) -> str | None:
        """Analyze the event and return an alert string if anomalous, else None."""
        pass


class DummyAnomalyDetector(BaseDetector):
    """
    Sprint 1 MVP Detector: Uses hardcoded statistical thresholds.
    No "Goldrandkante" - just basic rule-matching.
    """

    def analyze(self, event: LogEvent) -> str | None:
        if event.event_type == "network":
            # Rule: Flag traffic heading to port 4444 (common Metasploit payload port)
            if event.dest_port == 4444:
                return f"Windows Alert: Suspicious network traffic to port 4444 from {event.source_ip}"

        elif event.event_type == "system":
            # Rule: Flag memory usage over 500MB
            if event.memory_usage_mb > 500.0:
                return f"Windows Alert: High memory usage ({event.memory_usage_mb}MB) by process {event.process_name}.exe"

        return None