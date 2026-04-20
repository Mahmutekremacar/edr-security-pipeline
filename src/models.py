"""
Data models for the EDR Framework.

This module defines Pydantic models for validating incoming telemetry data
from endpoints. It supports two primary event types:
- Network Traffic Events
- RAM/Memory Activity Events
"""

from pydantic import BaseModel, Field
from typing import Literal
from datetime import datetime


class NetworkTrafficEvent(BaseModel):
    """
    Represents a network traffic event from an endpoint.

    Attributes:
        event_type: Always "network_traffic" for this event type
        source_ip: Source IP address
        destination_ip: Destination IP address
        source_port: Source port number
        destination_port: Destination port number
        protocol: Network protocol (e.g., TCP, UDP)
        bytes_sent: Number of bytes sent
        timestamp: When the event occurred
    """
    event_type: Literal["network_traffic"] = "network_traffic"
    source_ip: str = Field(..., description="Source IP address")
    destination_ip: str = Field(..., description="Destination IP address")
    source_port: int = Field(..., ge=0, le=65535, description="Source port number")
    destination_port: int = Field(..., ge=0, le=65535, description="Destination port number")
    protocol: str = Field(default="TCP", description="Network protocol")
    bytes_sent: int = Field(default=0, ge=0, description="Number of bytes sent")
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class MemoryActivityEvent(BaseModel):
    """
    Represents a memory/RAM activity event from an endpoint.

    Attributes:
        event_type: Always "memory_activity" for this event type
        process_name: Name of the process
        process_id: Process ID (PID)
        memory_usage_mb: Memory usage in megabytes
        memory_percentage: Percentage of total system memory used
        timestamp: When the event occurred
    """
    event_type: Literal["memory_activity"] = "memory_activity"
    process_name: str = Field(..., description="Name of the process")
    process_id: int = Field(..., ge=0, description="Process ID")
    memory_usage_mb: float = Field(..., ge=0, description="Memory usage in MB")
    memory_percentage: float = Field(..., ge=0, le=100, description="Memory percentage")
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class TelemetryData(BaseModel):
    """
    Union type for incoming telemetry data.
    Accepts either NetworkTrafficEvent or MemoryActivityEvent.
    """
    pass


class DetectionResult(BaseModel):
    """
    Represents the result of a detection plugin analysis.

    Attributes:
        plugin_name: Name of the detection plugin that generated this result
        is_anomalous: Whether the data was flagged as anomalous
        severity: Severity level (low, medium, high, critical)
        reason: Human-readable reason for the detection
        confidence: Confidence score (0.0 to 1.0)
        timestamp: When the detection occurred
    """
    plugin_name: str
    is_anomalous: bool
    severity: Literal["low", "medium", "high", "critical"] = "low"
    reason: str
    confidence: float = Field(..., ge=0.0, le=1.0)
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class AlertData(BaseModel):
    """
    Represents an alert to be triggered when anomalies are detected.

    Attributes:
        alert_id: Unique identifier for the alert
        event_data: The original event data that triggered the alert
        detection_results: List of detection results from various plugins
        alert_level: Overall alert severity level
        timestamp: When the alert was created
    """
    alert_id: str
    event_data: dict
    detection_results: list[DetectionResult]
    alert_level: Literal["low", "medium", "high", "critical"]
    timestamp: datetime = Field(default_factory=datetime.utcnow)
