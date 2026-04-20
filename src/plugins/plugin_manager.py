"""
Plugin Manager for the EDR Framework.

This module manages the registration, execution, and lifecycle of detection
plugins. It provides a centralized interface for loading, enabling, disabling,
and executing plugins.
"""

from typing import Union, List
from models import NetworkTrafficEvent, MemoryActivityEvent, DetectionResult
from plugins.base_plugin import DetectionPlugin


class PluginManager:
    """
    Manages the lifecycle and execution of detection plugins.

    Responsibilities:
    - Register and unregister plugins
    - Enable/disable plugins
    - Execute plugins on incoming events
    - Aggregate results from multiple plugins
    """

    def __init__(self):
        """Initialize the plugin manager."""
        self.plugins: dict[str, DetectionPlugin] = {}

    def register_plugin(self, plugin: DetectionPlugin) -> None:
        """
        Register a detection plugin.

        Args:
            plugin: The plugin instance to register

        Raises:
            ValueError: If a plugin with the same name is already registered
        """
        if plugin.name in self.plugins:
            raise ValueError(f"Plugin '{plugin.name}' is already registered")

        self.plugins[plugin.name] = plugin
        print(f"[PluginManager] Registered plugin: {plugin.name} (v{plugin.version})")

    def unregister_plugin(self, plugin_name: str) -> None:
        """
        Unregister a detection plugin.

        Args:
            plugin_name: Name of the plugin to unregister

        Raises:
            KeyError: If the plugin is not registered
        """
        if plugin_name not in self.plugins:
            raise KeyError(f"Plugin '{plugin_name}' is not registered")

        del self.plugins[plugin_name]
        print(f"[PluginManager] Unregistered plugin: {plugin_name}")

    def enable_plugin(self, plugin_name: str) -> None:
        """
        Enable a plugin.

        Args:
            plugin_name: Name of the plugin to enable

        Raises:
            KeyError: If the plugin is not registered
        """
        if plugin_name not in self.plugins:
            raise KeyError(f"Plugin '{plugin_name}' is not registered")

        self.plugins[plugin_name].enable()
        print(f"[PluginManager] Enabled plugin: {plugin_name}")

    def disable_plugin(self, plugin_name: str) -> None:
        """
        Disable a plugin.

        Args:
            plugin_name: Name of the plugin to disable

        Raises:
            KeyError: If the plugin is not registered
        """
        if plugin_name not in self.plugins:
            raise KeyError(f"Plugin '{plugin_name}' is not registered")

        self.plugins[plugin_name].disable()
        print(f"[PluginManager] Disabled plugin: {plugin_name}")

    def analyze(
            self, event: Union[NetworkTrafficEvent, MemoryActivityEvent]
    ) -> List[DetectionResult]:
        """
        Run all enabled plugins on an event.

        Args:
            event: The telemetry event to analyze

        Returns:
            List[DetectionResult]: Results from all enabled plugins
        """
        results = []

        for plugin_name, plugin in self.plugins.items():
            if plugin.enabled:
                try:
                    result = plugin.analyze(event)
                    results.append(result)
                except Exception as e:
                    print(f"[PluginManager] Error in plugin '{plugin_name}': {str(e)}")

        return results

    def get_plugin_info(self) -> List[dict]:
        """
        Get information about all registered plugins.

        Returns:
            List[dict]: Information about each plugin
        """
        return [plugin.get_info() for plugin in self.plugins.values()]

    def get_plugin_count(self) -> int:
        """
        Get the number of registered plugins.

        Returns:
            int: Number of plugins
        """
        return len(self.plugins)

    def get_enabled_plugin_count(self) -> int:
        """
        Get the number of enabled plugins.

        Returns:
            int: Number of enabled plugins
        """
        return sum(1 for plugin in self.plugins.values() if plugin.enabled)
