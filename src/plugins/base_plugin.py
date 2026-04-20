"""
Base plugin interface for the EDR Framework.

This module defines the abstract base class that all detection plugins must
inherit from. This ensures a consistent interface and enables easy extension
of the detection system with new algorithms.
"""

from abc import ABC, abstractmethod
from typing import Union
from datetime import datetime
from models import NetworkTrafficEvent, MemoryActivityEvent, DetectionResult


class DetectionPlugin(ABC):
    """
    Abstract base class for all detection plugins.

    All detection plugins must inherit from this class and implement the
    `analyze` method. This ensures consistency and allows for easy plugin
    registration and management.
    """

    def __init__(self, name: str, version: str = "1.0"):
        """
        Initialize the detection plugin.

        Args:
            name: Name of the plugin
            version: Version of the plugin
        """
        self.name = name
        self.version = version
        self.enabled = True

    @abstractmethod
    def analyze(self, event: Union[NetworkTrafficEvent, MemoryActivityEvent]) -> DetectionResult:
        """
        Analyze an event and determine if it is anomalous.

        Args:
            event: The telemetry event to analyze

        Returns:
            DetectionResult: The result of the analysis
        """
        pass

    def enable(self):
        """Enable this plugin."""
        self.enabled = True

    def disable(self):
        """Disable this plugin."""
        self.enabled = False

    def get_info(self) -> dict:
        """
        Get information about this plugin.

        Returns:
            dict: Plugin metadata
        """
        return {
            "name": self.name,
            "version": self.version,
            "enabled": self.enabled,
            "class": self.__class__.__name__
        }
