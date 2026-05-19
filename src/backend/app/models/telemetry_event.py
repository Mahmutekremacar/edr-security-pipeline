from dataclasses import dataclass

from datetime import datetime

from uuid import uuid4


@dataclass
class TelemetryEvent:

    payload: object

    source_client: str

    event_id: str = None

    received_at: str = None

    retry_count: int = 0

    def __post_init__(self):

        if self.event_id is None:

            self.event_id = str(
                uuid4()
            )

        if self.received_at is None:

            self.received_at = (

                datetime.utcnow()
                .isoformat()
            )