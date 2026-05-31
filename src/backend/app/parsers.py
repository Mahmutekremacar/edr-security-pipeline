import re
from datetime import datetime, timezone
from typing import Any

from app.schemas import CommonLog, LogParserInterface


class SysmonLogParser(LogParserInterface):
    def parse(self, raw_log: dict[str, Any]) -> CommonLog:
        event_data = raw_log.get("EventData") or raw_log.get("event_data") or {}

        return CommonLog(
            client_id=raw_log.get("client_id"),
            timestamp=raw_log.get("timestamp") or event_data.get("UtcTime") or "",
            os_type=raw_log.get("os_type") or "windows",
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
    def parse(self, raw_log: str | dict[str, Any]) -> CommonLog:
        if isinstance(raw_log, str):
            raw_log = self._parse_line(raw_log)

        event_data = raw_log.get("event_data") or raw_log.get("EventData") or raw_log

        return CommonLog(
            client_id=raw_log.get("client_id"),
            timestamp=raw_log.get("timestamp") or "",
            os_type=raw_log.get("os_type") or "linux",
            event_type=raw_log.get("event_type") or "auditd",
            event_id=_to_str(raw_log.get("event_id")),
            record_id=_to_str(raw_log.get("record_id")),
            user_id=_to_str(
                event_data.get("auid")
                or event_data.get("uid")
                or event_data.get("user_id")
            ),
            user_name=event_data.get("user_name"),
            command=(
                event_data.get("comm")
                or event_data.get("command")
                or event_data.get("exe")
            ),
            source_system="auditd",
            raw_data=raw_log,
        )

    def _parse_line(self, line: str) -> dict[str, Any]:
        event_id = None
        timestamp = ""

        match = re.search(r"msg=audit\(([\d.]+:\d+)\)", line)
        if match:
            event_id = match.group(1)
            epoch = event_id.split(":")[0]
            timestamp = datetime.fromtimestamp(
                float(epoch),
                tz=timezone.utc,
            ).isoformat()

        values = dict(re.findall(r'([^\s=]+)=([^\s=]+|"[^"]*")', line))
        values = {
            key: value.strip('"')
            for key, value in values.items()
        }

        return {
            "timestamp": timestamp,
            "event_type": "auditd",
            "event_id": event_id,
            "event_data": values,
        }

def _to_str(value: Any) -> str | None:
    if value is None:
        return None
    return str(value)
