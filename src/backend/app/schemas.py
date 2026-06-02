from abc import ABC, abstractmethod
from pydantic import BaseModel, Field
from typing import Any, Dict, List, Literal, Optional


ClientId = str
Hostname = str


class ClientRegistration(BaseModel):
    client_id: ClientId = Field(
        min_length=1,
        max_length=64,
        pattern=r"^[a-zA-Z0-9_-]+$",
    )
    hostname: Optional[Hostname] = Field(
        default=None,
        min_length=1,
        max_length=255,
        pattern=r"^[a-zA-Z0-9.-]+$",
    )
    environment: Optional[Literal["dev", "test", "prod", "lab"]] = None
    description: Optional[str] = Field(default=None, max_length=500)

class ClientStats(BaseModel):
    client_id: ClientId = Field(min_length=1, max_length=64)
    hostname: Optional[Hostname] = Field(default=None, max_length=255)
    environment: Optional[str] = Field(default=None, max_length=50)
    description: Optional[str] = Field(default=None, max_length=500)
    logs_received: int = 0
    batches_received: int = 0
    last_seen: Optional[str] = None

class ProcessingResult(BaseModel):
    status: str = Field(default="received", max_length=50)
    message_count: int
    rejected_count: int = 0
    alerts_triggered: int = 0
    event_type_counts: Dict[str, int] = {}
    source: Optional[str] = Field(default=None, max_length=64)


class CommonLog(BaseModel):
    client_id: Optional[ClientId] = Field(default=None, max_length=64)
    timestamp: str = Field(default="", max_length=64)
    os_type: Literal["windows", "linux", "unknown"]
    event_type: Optional[str] = Field(default=None, max_length=100)
    event_id: Optional[str] = Field(default=None, max_length=100)
    record_id: Optional[str] = Field(default=None, max_length=100)
    user_id: Optional[str] = Field(default=None, max_length=100)
    user_name: Optional[str] = Field(default=None, max_length=255)
    command: Optional[str] = Field(default=None, max_length=2000)
    source_system: str = Field(min_length=1, max_length=100)
    raw_data: Dict[str, Any]


class LogParserInterface(ABC):
    @abstractmethod
    def can_parse(self, raw_log: Any) -> bool:
        pass

    @abstractmethod
    def parse(self, raw_log: Any) -> CommonLog:
        pass


class ClientLogRequest(BaseModel):
    source: str = Field(default="unknown", max_length=100)
    messages: List[Dict[str, Any]] = Field(min_length=1, max_length=1000)
