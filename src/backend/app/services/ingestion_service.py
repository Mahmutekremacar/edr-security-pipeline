from threading import Lock

from typing import Dict
from typing import Optional

from app.schemas.logs import (
    IngestBatchRequest,
    PipelineSummary
)

from app.services.client_service import (
    ClientService
)

from app.runtime.shared_queue import (
    event_queue
)

from app.runtime.metrics import (
    metrics
)

from app.models.telemetry_event import (
    TelemetryEvent
)


class IngestionService:

    def __init__(

            self,

            client_service: ClientService
    ):

        self.client_service = (
            client_service
        )

        self._last_results: Dict[
            str,
            PipelineSummary
        ] = {}

        self._lock = Lock()

    async def ingest(

            self,

            client_id: str,

            request: IngestBatchRequest,

            hostname: str | None

    ) -> PipelineSummary:

        self.client_service.get_or_create_client(

            client_id,

            hostname
        )

        self.client_service.update_client_stats(

            client_id,

            len(request.messages)
        )

        accepted = 0

        for msg in request.messages:

            telemetry_event = (

                TelemetryEvent(

                    payload=msg.model_dump(),

                    source_client=client_id
                )
            )

            await event_queue.put(

                telemetry_event.payload
            )

            accepted += 1

        metrics[
            "accepted_batches"
        ] += 1

        metrics[
            "accepted_events"
        ] += accepted

        result = PipelineSummary(

            status="accepted",

            message_count=accepted,

            alerts_triggered=0,

            event_type_counts={},

            source=client_id
        )

        with self._lock:

            self._last_results[
                client_id
            ] = result

        return result

    def last_result(

            self,

            client_id: str

    ) -> Optional[PipelineSummary]:

        with self._lock:

            return self._last_results.get(
                client_id
            )