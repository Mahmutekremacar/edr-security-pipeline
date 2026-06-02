from typing import Any

from app.schemas import CommonLog, LogParserInterface


class WindowsLogParser(LogParserInterface):
    windows_event_types = {
        "sysmon",
        "PowerShell",
        "PowerShell-Operational",
        "DNS-Client",
        "Windows Defender",
        "TaskScheduler",
        "Firewall With Advanced Security",
        "TerminalServices-LocalSessionManager",
        "DriverFrameworks-UserMode",
        "WindowsUpdateClient",
    }

    def can_parse(self, raw_log: Any) -> bool:
        if not isinstance(raw_log, dict):
            return False

        if "EventData" in raw_log:
            return True

        if raw_log.get("event_type") in self.windows_event_types:
            return True

        return False

    def parse(self, raw_log: dict[str, Any]) -> CommonLog:
        event_data = (
            raw_log.get("EventData")
            or raw_log.get("event_data")
            or {}
        )

        return CommonLog(
            client_id=raw_log.get("client_id"),
            timestamp=raw_log.get("timestamp") or event_data.get("UtcTime") or "",
            os_type=_normalize_os_type(raw_log.get("os_type"), "windows"),
            event_type=raw_log.get("event_type") or "sysmon",
            event_id=_to_str(raw_log.get("event_id")),
            record_id=_to_str(raw_log.get("record_id")),
            user_id=None,
            user_name=event_data.get("User") or raw_log.get("user_name"),
            command=event_data.get("CommandLine") or event_data.get("Image"),
            source_system=raw_log.get("event_type") or "sysmon",
            raw_data=raw_log,
        )


class AuditdLogParser(LogParserInterface):
    def can_parse(self, raw_log: Any) -> bool:
        return isinstance(raw_log, dict) and "auditd_raw" in raw_log

    def parse(self, raw_log: dict[str, Any]) -> CommonLog:
        event = raw_log.get("event") if isinstance(raw_log.get("event"), dict) else {}
        user = raw_log.get("user") if isinstance(raw_log.get("user"), dict) else {}
        process = raw_log.get("process") if isinstance(raw_log.get("process"), dict) else {}

        return CommonLog(
            client_id=raw_log.get("client_id"),
            timestamp=raw_log.get("@timestamp") or "",
            os_type="linux",
            event_type=event.get("type") or "auditd",
            event_id=_to_str(event.get("id")),
            record_id=None,
            user_id=_to_str(user.get("auid")),
            user_name=user.get("name"),
            command=(
                process.get("command_line")
                or process.get("executable")
            ),
            source_system="auditd",
            raw_data=raw_log,
        )


class UnknownLogParser(LogParserInterface):
    def can_parse(self, raw_log: Any) -> bool:
        return True

    def parse(self, raw_log: Any) -> CommonLog:
        if isinstance(raw_log, dict):
            raw_data = raw_log
            client_id = raw_log.get("client_id")
        else:
            raw_data = {"raw_value": raw_log}
            client_id = None

        return CommonLog(
            client_id=client_id,
            timestamp=raw_data.get("timestamp") or raw_data.get("@timestamp") or "",
            os_type=_normalize_os_type(raw_data.get("os_type"), "unknown"),
            event_type=raw_data.get("event_type") or "unknown",
            event_id=_to_str(raw_data.get("event_id")),
            record_id=_to_str(raw_data.get("record_id")),
            user_id=None,
            user_name=None,
            command=None,
            source_system="unknown",
            raw_data=raw_data,
        )


def _to_str(value: Any) -> str | None:
    if value is None:
        return None
    return str(value)


def _normalize_os_type(value: Any, default: str) -> str:
    if value is None:
        return default

    normalized = str(value).lower()
    if normalized.startswith("windows"):
        return "windows"
    if normalized.startswith("linux"):
        return "linux"

    return default
