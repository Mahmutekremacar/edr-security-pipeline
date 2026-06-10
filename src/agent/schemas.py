from typing import Optional, Union, Literal
from pydantic import BaseModel, Field, model_validator

# ==========================================
# INDIVIDUAL SYSMON SCHEMAS
# ==========================================

class SysmonEvent1_ProcessCreation(BaseModel):
    event_id: Literal["1"] = Field(default="1", alias="EventID")
    UtcTime: str
    ProcessGuid: str
    ProcessId: int
    Image: str
    FileVersion: Optional[str] = None
    Description: Optional[str] = None
    Product: Optional[str] = None
    Company: Optional[str] = None
    OriginalFileName: Optional[str] = None
    CommandLine: str
    CurrentDirectory: str
    User: str
    LogonGuid: str
    LogonId: str
    TerminalSessionId: int
    IntegrityLevel: str
    Hashes: str
    ParentProcessGuid: str
    ParentProcessId: int
    ParentImage: str
    ParentCommandLine: str
    UserLogonId: Optional[str] = None

class SysmonEvent2_FileCreateTime(BaseModel):
    event_id: Literal["2"] = Field(default="2", alias="EventID")
    UtcTime: str
    ProcessGuid: str
    ProcessId: int
    Image: str
    TargetFilename: str
    CreationUtcTime: str
    PreviousCreationUtcTime: str
    User: Optional[str] = None

class SysmonEvent3_NetworkConnection(BaseModel):
    event_id: Literal["3"] = Field(default="3", alias="EventID")
    UtcTime: str
    ProcessGuid: str
    ProcessId: int
    Image: str
    User: str
    Protocol: str
    Initiated: str
    SourceIsIpv6: str
    SourceIp: str
    SourceHostname: Optional[str] = None
    SourcePort: int
    SourcePortName: Optional[str] = None
    DestinationIsIpv6: str
    DestinationIp: str
    DestinationHostname: Optional[str] = None
    DestinationPort: int
    DestinationPortName: Optional[str] = None

class SysmonEvent4_ServiceStateChanged(BaseModel):
    event_id: Literal["4"] = Field(default="4", alias="EventID")
    UtcTime: str
    State: str
    Version: str
    SchemaVersion: str

class SysmonEvent5_ProcessTerminated(BaseModel):
    event_id: Literal["5"] = Field(default="5", alias="EventID")
    UtcTime: str
    ProcessGuid: str
    ProcessId: int
    Image: str
    User: str

class SysmonEvent6_DriverLoaded(BaseModel):
    event_id: Literal["6"] = Field(default="6", alias="EventID")
    UtcTime: str
    ImageLoaded: str
    Hashes: str
    Signed: str
    Signature: Optional[str] = None
    SignatureStatus: Optional[str] = None

class SysmonEvent7_ImageLoaded(BaseModel):
    event_id: Literal["7"] = Field(default="7", alias="EventID")
    UtcTime: str
    ProcessGuid: str
    ProcessId: int
    Image: str
    ImageLoaded: str
    FileVersion: Optional[str] = None
    Description: Optional[str] = None
    Product: Optional[str] = None
    Company: Optional[str] = None
    OriginalFileName: Optional[str] = None
    Hashes: str
    Signed: str
    Signature: Optional[str] = None
    SignatureStatus: Optional[str] = None

class SysmonEvent8_CreateRemoteThread(BaseModel):
    event_id: Literal["8"] = Field(default="8", alias="EventID")
    UtcTime: str
    SourceProcessGuid: str
    SourceProcessId: int
    SourceImage: str
    TargetProcessGuid: str
    TargetProcessId: int
    TargetImage: str
    NewThreadId: int
    StartAddress: str
    StartModule: Optional[str] = None
    StartFunction: Optional[str] = None

class SysmonEvent9_RawAccessRead(BaseModel):
    event_id: Literal["9"] = Field(default="9", alias="EventID")
    UtcTime: str
    ProcessGuid: str
    ProcessId: int
    Image: str
    Device: str

class SysmonEvent10_ProcessAccess(BaseModel):
    event_id: Literal["10"] = Field(default="10", alias="EventID")
    UtcTime: str
    SourceProcessGuid: Optional[str] = None
    SourceProcessId: int
    SourceThreadId: int
    SourceImage: str
    TargetProcessGuid: Optional[str] = None
    TargetProcessId: int
    TargetImage: str
    GrantedAccess: str
    CallTrace: str
    RuleName: Optional[str] = None

class SysmonEvent11_FileCreate(BaseModel):
    event_id: Literal["11"] = Field(default="11", alias="EventID")
    UtcTime: str
    ProcessGuid: str
    ProcessId: int
    Image: str
    TargetFilename: str
    CreationUtcTime: str
    User: Optional[str] = None

class SysmonEvent12_RegistryObjectCreateDelete(BaseModel):
    event_id: Literal["12"] = Field(default="12", alias="EventID")
    EventType: str
    UtcTime: str
    ProcessGuid: str
    ProcessId: int
    Image: str
    TargetObject: str
    User: Optional[str] = None

class SysmonEvent13_RegistryValueSet(BaseModel):
    event_id: Literal["13"] = Field(default="13", alias="EventID")
    EventType: str
    UtcTime: str
    ProcessGuid: str
    ProcessId: int
    Image: str
    TargetObject: str
    Details: str
    User: Optional[str] = None

class SysmonEvent14_RegistryKeyAndValueRename(BaseModel):
    event_id: Literal["14"] = Field(default="14", alias="EventID")
    EventType: str
    UtcTime: str
    ProcessGuid: str
    ProcessId: int
    Image: str
    TargetObject: str
    NewName: str
    User: Optional[str] = None

class SysmonEvent15_FileCreateStreamHash(BaseModel):
    event_id: Literal["15"] = Field(default="15", alias="EventID")
    UtcTime: str
    ProcessGuid: str
    ProcessId: int
    Image: str
    TargetFilename: str
    CreationUtcTime: str
    Hash: str

class SysmonEvent16_ConfigStateChanged(BaseModel):
    event_id: Literal["16"] = Field(default="16", alias="EventID")
    UtcTime: str
    Configuration: str
    ConfigurationFileHash: str

class SysmonEvent17_PipeCreated(BaseModel):
    event_id: Literal["17"] = Field(default="17", alias="EventID")
    EventType: str
    UtcTime: str
    ProcessGuid: str
    ProcessId: int
    PipeName: str
    Image: str
    User: Optional[str] = None

class SysmonEvent18_PipeConnected(BaseModel):
    event_id: Literal["18"] = Field(default="18", alias="EventID")
    EventType: str
    UtcTime: str
    ProcessGuid: str
    ProcessId: int
    PipeName: str
    Image: str
    User: Optional[str] = None

class SysmonEvent19_WmiEventFilter(BaseModel):
    event_id: Literal["19"] = Field(default="19", alias="EventID")
    EventType: str
    UtcTime: str
    Operation: str
    User: str
    EventNamespace: str
    Name: str
    Query: str

class SysmonEvent20_WmiEventConsumer(BaseModel):
    event_id: Literal["20"] = Field(default="20", alias="EventID")
    EventType: str
    UtcTime: str
    Operation: str
    User: str
    Name: str
    Type: str
    Destination: str

class SysmonEvent21_WmiEventConsumerToFilter(BaseModel):
    event_id: Literal["21"] = Field(default="21", alias="EventID")
    EventType: str
    UtcTime: str
    Operation: str
    User: str
    Consumer: str
    Filter: str

class SysmonEvent22_DnsEvent(BaseModel):
    event_id: Literal["22"] = Field(default="22", alias="EventID")
    UtcTime: str
    ProcessGuid: str
    ProcessId: int
    QueryName: str
    QueryStatus: int
    QueryResults: Optional[str] = None
    Image: str
    User: Optional[str] = None

class SysmonEvent23_FileDeleteArchived(BaseModel):
    event_id: Literal["23"] = Field(default="23", alias="EventID")
    UtcTime: str
    ProcessGuid: str
    ProcessId: int
    Image: str
    User: str
    TargetFilename: str
    Hashes: str
    IsExecutable: str
    Archived: str

class SysmonEvent24_ClipboardChange(BaseModel):
    event_id: Literal["24"] = Field(default="24", alias="EventID")
    UtcTime: str
    ProcessGuid: str
    ProcessId: int
    Image: str
    User: str
    ClientComputerName: str
    Hashes: str
    Archived: str

class SysmonEvent25_ProcessTampering(BaseModel):
    event_id: Literal["25"] = Field(default="25", alias="EventID")
    UtcTime: str
    ProcessGuid: str
    ProcessId: int
    Image: str
    Type: str
    User: Optional[str] = None

class SysmonEvent26_FileDeleteDetected(BaseModel):
    event_id: Literal["26"] = Field(default="26", alias="EventID")
    UtcTime: str
    ProcessGuid: str
    ProcessId: int
    Image: str
    User: str
    TargetFilename: str
    Hashes: str
    IsExecutable: str

class SysmonEvent27_FileBlockExecutable(BaseModel):
    event_id: Literal["27"] = Field(default="27", alias="EventID")
    UtcTime: str
    ProcessGuid: str
    ProcessId: int
    Image: str
    TargetFilename: str
    Hashes: Optional[str] = None

class SysmonEvent28_FileBlockShredding(BaseModel):
    event_id: Literal["28"] = Field(default="28", alias="EventID")
    UtcTime: str
    ProcessGuid: str
    ProcessId: int
    Image: str
    TargetFilename: str
    Hashes: Optional[str] = None

class SysmonEvent29_ProcessExecutableChanged(BaseModel):
    event_id: Literal["29"] = Field(default="29", alias="EventID")
    UtcTime: str
    ProcessGuid: str
    ProcessId: int
    Image: str
    TargetFilename: str
    Hashes: Optional[str] = None


# ==========================================
# COMBINED UNION DATA TYPE
# ==========================================

SysmonDataUnion = Union[
    SysmonEvent1_ProcessCreation, 
    SysmonEvent2_FileCreateTime, 
    SysmonEvent3_NetworkConnection,
    SysmonEvent4_ServiceStateChanged, 
    SysmonEvent5_ProcessTerminated, 
    SysmonEvent6_DriverLoaded, 
    SysmonEvent7_ImageLoaded,
    SysmonEvent8_CreateRemoteThread, 
    SysmonEvent9_RawAccessRead, 
    SysmonEvent10_ProcessAccess,
    SysmonEvent11_FileCreate, 
    SysmonEvent12_RegistryObjectCreateDelete, 
    SysmonEvent13_RegistryValueSet,
    SysmonEvent14_RegistryKeyAndValueRename, 
    SysmonEvent15_FileCreateStreamHash, 
    SysmonEvent16_ConfigStateChanged,
    SysmonEvent17_PipeCreated, 
    SysmonEvent18_PipeConnected, 
    SysmonEvent19_WmiEventFilter, 
    SysmonEvent20_WmiEventConsumer,
    SysmonEvent21_WmiEventConsumerToFilter, 
    SysmonEvent22_DnsEvent, 
    SysmonEvent23_FileDeleteArchived,
    SysmonEvent24_ClipboardChange, 
    SysmonEvent25_ProcessTampering, 
    SysmonEvent26_FileDeleteDetected,
    SysmonEvent27_FileBlockExecutable, 
    SysmonEvent28_FileBlockShredding, 
    SysmonEvent29_ProcessExecutableChanged
]


# ==========================================
# UNIFIED GLOBAL SCHEMA
# ==========================================

class UnifiedEventSchema(BaseModel):
    """Strict evaluation container schema with fast discriminator routing."""
    event_type: str = "sysmon"
    record_id: int
    event_id: str
    timestamp: str
    EventData: SysmonDataUnion = Field(..., discriminator="event_id")

    @model_validator(mode="before")
    @classmethod
    def inject_event_id_into_event_data(cls, data: dict) -> dict:
        if isinstance(data, dict):
            event_id = data.get("event_id")
            event_data = data.get("EventData")
            if event_id and isinstance(event_data, dict):
                event_data["event_id"] = str(event_id)
        return data