from datetime import datetime, timezone
from threading import Lock
from typing import Dict, List, Optional

from app.parsers import AuditdLogParser, SysmonLogParser
from app.processing import LogNormalizer, LogVectorizer
from app.schemas import ClientRegistration, ClientLogRequest, ClientStats, CommonLog, ProcessingResult


clients: Dict[str, ClientStats] = {}
logs_by_client: Dict[str, List[dict]] = {}
last_results: Dict[str, ProcessingResult] = {}
lock = Lock()

sysmon_parser = SysmonLogParser()
auditd_parser = AuditdLogParser()
normalizer = LogNormalizer()
vectorizer = LogVectorizer()

metrics = {
    "accepted_batches": 0,
    "accepted_events": 0,
}


def register_client(registration: ClientRegistration) -> ClientStats:
    with lock:
        existing = clients.get(registration.client_id)
        if existing:
            existing.hostname = registration.hostname or existing.hostname
            existing.environment = registration.environment or existing.environment
            existing.description = registration.description or existing.description
            return existing

        stats = ClientStats(
            client_id=registration.client_id,
            hostname=registration.hostname,
            environment=registration.environment,
            description=registration.description,
        )
        clients[registration.client_id] = stats
        return stats


def list_clients() -> List[ClientStats]:
    with lock:
        return list(clients.values())


def get_stats() -> dict:
    with lock:
        total_logs = sum(client.logs_received for client in clients.values())
        total_batches = sum(client.batches_received for client in clients.values())

        return {
            "registered_clients": len(clients),
            "total_batches_received": total_batches,
            "total_logs_received": total_logs,
            "clients": list(clients.values()),
        }


async def process_logs(
    client_id: str,
    request: ClientLogRequest,
    hostname: str | None = None,
) -> ProcessingResult:
    create_or_update_client(client_id, hostname)
    update_client_stats(client_id, len(request.messages))

    accepted = 0
    event_type_counts = {}
    stored_logs = []

    for message in request.messages:
        raw_log = prepare_raw_log(message, client_id)
        common_log = to_common_log(raw_log)
        normalized_log = normalizer.normalize(common_log)
        vector = vectorizer.vectorize(normalized_log)

        stored_logs.append({
            "log": common_log.model_dump(),
            "normalized": normalized_log,
            "vector": vector,
        })

        event_type = common_log.event_type or "unknown"
        event_type_counts[event_type] = event_type_counts.get(event_type, 0) + 1
        accepted += 1

    metrics["accepted_batches"] += 1
    metrics["accepted_events"] += accepted

    result = ProcessingResult(
        status="stored",
        message_count=accepted,
        alerts_triggered=0,
        event_type_counts=event_type_counts,
        source=client_id,
    )

    with lock:
        logs_by_client.setdefault(client_id, []).extend(stored_logs)
        last_results[client_id] = result

    return result


def get_logs(client_id: str | None = None) -> List[dict]:
    with lock:
        if client_id is not None:
            return list(logs_by_client.get(client_id, []))

        all_logs = []
        for logs in logs_by_client.values():
            all_logs.extend(logs)
        return all_logs


def get_last_result(client_id: str) -> Optional[ProcessingResult]:
    with lock:
        return last_results.get(client_id)


def create_or_update_client(client_id: str, hostname: str | None = None) -> ClientStats:
    with lock:
        stats = clients.get(client_id)
        if not stats:
            stats = ClientStats(client_id=client_id, description="auto-registered")
            clients[client_id] = stats

        if hostname:
            stats.hostname = hostname

        return stats


def update_client_stats(client_id: str, log_count: int):
    with lock:
        stats = clients.get(client_id)
        if stats:
            stats.batches_received += 1
            stats.logs_received += log_count
            stats.last_seen = datetime.now(timezone.utc).isoformat()


def prepare_raw_log(message, client_id: str) -> dict:
    if isinstance(message, str):
        return {
            "client_id": client_id,
            "event_type": "auditd",
            "raw_line": message,
        }

    raw_log = dict(message)
    raw_log["client_id"] = client_id
    return raw_log


def to_common_log(raw_log: dict) -> CommonLog:
    source_system = raw_log.get("event_type", "")

    if source_system == "auditd":
        if "raw_line" in raw_log:
            common_log = auditd_parser.parse(raw_log["raw_line"])
            return common_log.model_copy(update={"client_id": raw_log.get("client_id")})

        return auditd_parser.parse(raw_log)

    if source_system in {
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
    }:
        return sysmon_parser.parse(raw_log)

    return CommonLog(
        client_id=raw_log.get("client_id"),
        timestamp=raw_log.get("timestamp") or "",
        os_type=raw_log.get("os_type") or "unknown",
        event_type=raw_log.get("event_type"),
        event_id=None,
        record_id=None,
        user_id=None,
        user_name=None,
        command=None,
        source_system=source_system or "unknown",
        raw_data=raw_log,
    )
