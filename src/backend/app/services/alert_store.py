"""
AlertStore — JSON file-based alert persistence.

Appends alert dicts to alerts.json in the working directory.
Thread-safe.  No external dependencies.
"""
import json
import os
from datetime import datetime, timezone
from threading import Lock
from typing import Any, Dict, List, Optional

ALERTS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "alerts.json")


class AlertStore:
    def __init__(self, path: str = ALERTS_FILE):
        self._path = os.path.abspath(path)
        self._lock = Lock()

    # ------------------------------------------------------------------
    # Write
    # ------------------------------------------------------------------
    def save(
        self,
        source: str,
        detector_name: str,
        severity: str,
        mitre_technique_id: str,
        mitre_tactic: str,
        message: str,
    ) -> None:
        entry: Dict[str, Any] = {
            "triggered_at":       datetime.now(timezone.utc).isoformat(),
            "source":             source,
            "detector":           detector_name,
            "severity":           severity,
            "mitre_technique_id": mitre_technique_id,
            "mitre_tactic":       mitre_tactic,
            "message":            message,
        }
        with self._lock:
            alerts = self._load_unlocked()
            alerts.append(entry)
            with open(self._path, "w", encoding="utf-8") as f:
                json.dump(alerts, f, indent=2)

    # ------------------------------------------------------------------
    # Read
    # ------------------------------------------------------------------
    def load_all(self, limit: int = 500) -> List[Dict[str, Any]]:
        with self._lock:
            alerts = self._load_unlocked()
        return alerts[-limit:]

    def load_by_severity(self, severity: str, limit: int = 500) -> List[Dict[str, Any]]:
        return [a for a in self.load_all(limit=limit) if a.get("severity") == severity.lower()]

    def load_by_technique(self, technique_id: str, limit: int = 500) -> List[Dict[str, Any]]:
        return [a for a in self.load_all(limit=limit) if a.get("mitre_technique_id") == technique_id]

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------
    def _load_unlocked(self) -> List[Dict[str, Any]]:
        if not os.path.exists(self._path):
            return []
        try:
            with open(self._path, encoding="utf-8") as f:
                data = json.load(f)
                return data if isinstance(data, list) else []
        except (json.JSONDecodeError, OSError):
            return []


# Module-level singleton — import this everywhere
alert_store = AlertStore()
