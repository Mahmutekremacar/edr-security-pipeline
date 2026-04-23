from pydantic import BaseModel, Field
from typing import Literal, Union, Dict, Any, Optional
from typing_extensions import Annotated

class NetworkLog(BaseModel):
    event_type: Literal["network"]
    source_ip: str
    dest_ip: str
    source_port: int
    dest_port: int
    protocol: str

class SysmonLog(BaseModel):
    event_type: Literal["sysmon"]
    RecordId: int
    ProviderName: Optional[str] = None
    EventId: Optional[int] = None

    EventData: Optional[Dict[str, Any]] = None 


PolymorphicLogEvent = Annotated[
    Union[NetworkLog, SysmonLog], 
    Field(discriminator="event_type")
]