from typing import Dict, Optional
from threading import Lock
from schemas.logs import IngestBatchRequest, PipelineSummary
from services.client_service import ClientService
from services.pipeline_service import DummyPipeline
from db.store import EventStore


class IngestionService:
    def __init__(self, client_service: ClientService, pipeline: DummyPipeline, store: EventStore):
        self.client_service = client_service
        self.pipeline = pipeline
        self.store = store
        self._last_results: Dict[str, PipelineSummary] = {}
        self._lock = Lock()

    def ingest(self, client_id: str, request: IngestBatchRequest, hostname: str | None) -> PipelineSummary:
        # 1. In-memory client registry (fast stats)
        self.client_service.get_or_create_client(client_id, hostname)
        self.client_service.update_client_stats(client_id, len(request.messages))

        # 2. Persist client to DB
        self.store.upsert_client(
            client_id=client_id,
            hostname=hostname,
            log_delta=len(request.messages),
            batch_delta=1,
        )

        # 3. Persist events; get back the new row IDs so alerts can FK to them
        event_row_ids = self.store.save_events(client_id, request.messages)

        # 4. Run detection pipeline
        source = f"{request.source}:{client_id}"
        result_dict = self.pipeline.process_batch(request.messages, source=source)

        # 5. Persist alerts (pop alert_details before building PipelineSummary)
        alert_details = result_dict.pop("alert_details", [])
        self.store.save_alerts(client_id, alert_details, event_row_ids)

        result = PipelineSummary(**result_dict)
        with self._lock:
            self._last_results[client_id] = result
        return result

    def last_result(self, client_id: str) -> Optional[PipelineSummary]:
        with self._lock:
            return self._last_results.get(client_id)
