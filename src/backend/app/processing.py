import ntpath
import posixpath
from datetime import datetime, timezone

from app.schemas import CommonLog


class LogNormalizer:
    def normalize(self, log: CommonLog) -> dict:
        return {
            "client_id": log.client_id,
            "timestamp": log.timestamp or datetime.now(timezone.utc).isoformat(),
            "os_type": _lower(log.os_type),
            "event_type": _lower(log.event_type),
            "event_id": log.event_id,
            "record_id": log.record_id,
            "user_id": log.user_id,
            "user_name": _lower(log.user_name),
            "command": _lower(_command_name(log.command)),
            "source_system": _lower(log.source_system),
        }


class LogVectorizer:
    def vectorize(self, normalized_log: dict) -> list[int]:
        os_type = normalized_log.get("os_type") or ""
        source_system = normalized_log.get("source_system") or ""
        command = normalized_log.get("command") or ""

        return [
            int(os_type == "windows"),
            int(os_type == "linux"),
            int(source_system == "sysmon"),
            int(source_system == "auditd"),
            int(bool(normalized_log.get("user_id") or normalized_log.get("user_name"))),
            int(bool(command)),
            int(_looks_suspicious(command)),
        ]


def _lower(value: str | None) -> str | None:
    if value is None:
        return None
    return value.lower()


def _command_name(command: str | None) -> str | None:
    if not command:
        return command

    if " " in command:
        return command

    return ntpath.basename(posixpath.basename(command))


def _looks_suspicious(command: str) -> bool:
    suspicious_words = [
        "powershell",
        "cmd.exe",
        "sudo",
        "whoami",
        "curl",
        "wget",
    ]
    return any(word in command for word in suspicious_words)
