from pydantic import BaseModel, Field, model_validator
from .sysmon_events import SysmonDataUnion
from typing import Literal, Union, Dict, Any, Optional, List
from typing_extensions import Annotated


class ClientRegistration(BaseModel):
    client_id: str
    hostname: Optional[str] = None
    environment: Optional[str] = None
    description: Optional[str] = None

class ClientStats(BaseModel):
    client_id: str
    hostname: Optional[str] = None
    environment: Optional[str] = None
    description: Optional[str] = None
    logs_received: int = 0
    batches_received: int = 0
    last_seen: Optional[str] = None

class PipelineSummary(BaseModel):
    status: str = "received"
    message_count: int
    alerts_triggered: int = 0
    event_type_counts: Dict[str, int] = {}
    source: Optional[str] = None



class NetworkLog(BaseModel):
    event_type: Literal["network"]
    source_ip: str
    dest_ip: str
    source_port: int
    dest_port: int
    protocol: str

class SysmonLog(BaseModel):
    event_type: Literal["sysmon"]
    record_id: Optional[int] = None
    event_id: str
    timestamp: Optional[str] = None
    EventData: SysmonDataUnion = Field(..., discriminator="event_id")

    @model_validator(mode="before")
    @classmethod
    def inject_event_id_into_event_data(cls, data: dict) -> dict:
        """Pydantic'in EventData içindeki doğru alt şemayı (1-29) bulabilmesi için dışarıdaki event_id'yi EventData'nın içine enjekte eder."""
        if isinstance(data, dict):
            event_id = data.get("event_id")
            event_data = data.get("EventData")
            if event_id and isinstance(event_data, dict):
                event_data["event_id"] = str(event_id)
        return data

class SystemLog(BaseModel):
    event_type: Literal["system"]
    process_name: Optional[str] = None
    memory_usage_mb: Optional[float] = None

PolymorphicLogEvent = Annotated[
    Union[NetworkLog, SysmonLog, SystemLog],
    Field(discriminator="event_type")
]


class IngestBatchRequest(BaseModel):
    source: str = "unknown"
    messages: List[PolymorphicLogEvent]