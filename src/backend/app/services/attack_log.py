"""Attack log — JSON persistence for chaos simulation iterations."""
import json
import os
import uuid
from datetime import datetime, timezone
from threading import Lock
from typing import Any, Dict, List

ATTACKS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "attacks.json")

# Maps virus script filenames to ATT&CK technique + expected detector name.
# Detector names must match the `name` class attribute in rules.py exactly.
VIRUS_MAP: Dict[str, Dict[str, str]] = {
    "c2_beacon.py":            {"technique": "T1071",     "detector": "C2 Port Detector"},
    "encoded_powershell.py":   {"technique": "T1059.001", "detector": "Suspicious Command-Line"},
    "registry_persistence.py": {"technique": "T1547.001", "detector": "Registry Persistence"},
    "lolbin_certutil.py":      {"technique": "T1105",     "detector": "LOLBIN Abuse Detector"},
    "defender_disable.py":     {"technique": "T1562.001", "detector": "AV / Defender Tampering"},
    "obfuscated_cmd.py":       {"technique": "T1027",     "detector": "Obfuscated Command-Line"},
    "lsass_access.py":         {"technique": "T1003.001", "detector": "LSASS Access / Credential Dump"},
    # --- Linux (auditd) attacks ---
    "linux_reverse_shell.sh":  {"technique": "T1059.004", "detector": "Linux Reverse Shell"},
    "linux_cred_dump.sh":      {"technique": "T1003.008", "detector": "Linux Credential Access"},
    "linux_cron_persist.sh":   {"technique": "T1053.003", "detector": "Linux Persistence"},
    "linux_wget_payload.sh":   {"technique": "T1105",     "detector": "Linux Tool Transfer"},
}


class AttackLog:
    def __init__(self, path: str = ATTACKS_FILE):
        self._path = os.path.abspath(path)
        self._lock = Lock()

    def log(self, target_ip: str, virus_script: str) -> Dict[str, Any]:
        meta = VIRUS_MAP.get(virus_script, {"technique": "unknown", "detector": "unknown"})
        entry: Dict[str, Any] = {
            "id":                str(uuid.uuid4())[:8],
            "timestamp":         datetime.now(timezone.utc).isoformat(),
            "target_ip":         target_ip,
            "virus_script":      virus_script,
            "technique":         meta["technique"],
            "expected_detector": meta["detector"],
        }
        with self._lock:
            existing = self._load_unlocked()
            existing.append(entry)
            with open(self._path, "w", encoding="utf-8") as f:
                json.dump(existing, f, indent=2)
        return entry

    def get_all(self, limit: int = 500) -> List[Dict[str, Any]]:
        with self._lock:
            return self._load_unlocked()[-limit:]

    def clear(self) -> None:
        with self._lock:
            with open(self._path, "w", encoding="utf-8") as f:
                json.dump([], f)

    def _load_unlocked(self) -> List[Dict[str, Any]]:
        if not os.path.exists(self._path):
            return []
        try:
            with open(self._path, encoding="utf-8") as f:
                data = json.load(f)
                return data if isinstance(data, list) else []
        except (json.JSONDecodeError, OSError):
            return []


attack_log = AttackLog()
