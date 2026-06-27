from pydantic import BaseModel, Field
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
    event_id: Optional[str] = None
    timestamp: Optional[str] = None
    EventData: Optional[Dict[str, Any]] = None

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