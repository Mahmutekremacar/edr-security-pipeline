from datetime import datetime, timezone
from threading import Lock
from typing import Dict, List

from schemas.logs import ClientRegistration, ClientStats, IngestBatchRequest, PipelineSummary

class IngestionService:
    """Receives log batches from different clients and forwards them to the pipeline."""

    def __init__(self, pipeline):
        self.pipeline = pipeline
        self._clients: Dict[str, ClientStats] = {}
        self._last_results: Dict[str, PipelineSummary] = {}
        self._lock = Lock()

    def register_client(self, registration: ClientRegistration) -> ClientStats:
        with self._lock:
            existing = self._clients.get(registration.client_id)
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
            self._clients[registration.client_id] = stats
            return stats

    def ingest(self, client_id: str, request: IngestBatchRequest, hostname: str | None) -> PipelineSummary:
        with self._lock:
            stats = self._clients.get(client_id)
            if not stats:
                stats = ClientStats(client_id=client_id, description="auto-registered")
                self._clients[client_id] = stats

            if hostname:
                stats.hostname = hostname

            stats.batches_received += 1
            stats.logs_received += len(request.messages)
            stats.last_seen = datetime.now(timezone.utc).isoformat()

        source = f"{request.source}:{client_id}"
        result = self.pipeline.process_batch(request.messages, source=source)

        with self._lock:
            self._last_results[client_id] = result

        return result

    def list_clients(self) -> List[ClientStats]:
        with self._lock:
            return list(self._clients.values())

    def get_stats(self) -> Dict[str, object]:
        with self._lock:
            total_logs = sum(client.logs_received for client in self._clients.values())
            total_batches = sum(client.batches_received for client in self._clients.values())
            return {
                "registered_clients": len(self._clients),
                "total_batches_received": total_batches,
                "total_logs_received": total_logs,
                "clients": list(self._clients.values()),
            }

    def last_result(self, client_id: str) -> PipelineSummary | None:
        with self._lock:
            return self._last_results.get(client_id)

    def aggregate_event_types(self) -> Dict[str, int]:
        result: Dict[str, int] = {}

        with self._lock:
            for summary in self._last_results.values():
                for k, v in summary.event_type_counts.items():
                    result[k] = result.get(k, 0) + v

        return result