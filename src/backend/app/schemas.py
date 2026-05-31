from pydantic import BaseModel
from typing import Any, Dict, List, Optional, Protocol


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

class ProcessingResult(BaseModel):
    status: str = "received"
    message_count: int
    alerts_triggered: int = 0
    event_type_counts: Dict[str, int] = {}
    source: Optional[str] = None


class CommonLog(BaseModel):
    client_id: Optional[str] = None
    timestamp: str
    os_type: str
    event_type: Optional[str] = None
    event_id: Optional[str] = None
    record_id: Optional[str] = None
    user_id: Optional[str] = None
    user_name: Optional[str] = None
    command: Optional[str] = None
    source_system: str
    raw_data: Dict[str, Any]


class LogParserInterface(Protocol):
    def parse(self, raw_log: Any) -> CommonLog:
        ...


class ClientLogRequest(BaseModel):
    source: str = "unknown"
    messages: List[Any]
