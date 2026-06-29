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
        """injects the external event_id into EventData so that Pydantic can locate the correct sub-schema"""
        if isinstance(data, dict):
            event_id = data.get("event_id")
            event_data = data.get("EventData")
            if event_id and isinstance(event_data, dict):
                event_data["event_id"] = str(event_id)
        return data

class AuditLog(BaseModel):
    event_type: Literal["auditd"] 
    record_id : Optional[Any] = None
    event_types: Optional[Any] = None
    timestamp : Optional[Any] = None
    process   : Optional[Any] = None
    cwd       : Optional[Any] = None
    exe_name : Optional[Any] = None
    exe : Optional[Any] = None
    user_name : Optional[Any] = None
    isUserSudo : Optional[Any] = None
    out_access_addr : Optional[Any] = None
    addr : Optional[Any] = None
    port : Optional[Any] = None

    model_config = {"extra":"allow"}

PolymorphicLogEvent = Annotated[
    Union[NetworkLog, SysmonLog,AuditLog], 
    Field(discriminator="event_type")
]



class IngestBatchRequest(BaseModel):
    source: str = "unknown"
    messages: List[PolymorphicLogEvent]