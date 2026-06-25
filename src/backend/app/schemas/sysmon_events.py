from typing import Optional, Union, Literal
from pydantic import BaseModel, Field

# ==========================================
# INDIVIDUAL SYSMON SCHEMAS (ZERO-DROP POLICY)
# ==========================================

class SysmonEvent1_ProcessCreation(BaseModel):
    event_id: Literal["1"] = Field(default="1", alias="EventID")
    UtcTime: Optional[str] = None
    ProcessGuid: Optional[str] = None
    ProcessId: Optional[int] = None
    Image: Optional[str] = None
    FileVersion: Optional[str] = None
    Description: Optional[str] = None
    Product: Optional[str] = None
    Company: Optional[str] = None
    OriginalFileName: Optional[str] = None
    CommandLine: Optional[str] = None
    CurrentDirectory: Optional[str] = None
    User: Optional[str] = None
    LogonGuid: Optional[str] = None
    LogonId: Optional[str] = None
    TerminalSessionId: Optional[int] = None
    IntegrityLevel: Optional[str] = None
    Hashes: Optional[str] = None
    ParentProcessGuid: Optional[str] = None
    ParentProcessId: Optional[int] = None
    ParentImage: Optional[str] = None
    ParentCommandLine: Optional[str] = None
    UserLogonId: Optional[str] = None

class SysmonEvent2_FileCreateTime(BaseModel):
    event_id: Literal["2"] = Field(default="2", alias="EventID")
    UtcTime: Optional[str] = None
    ProcessGuid: Optional[str] = None
    ProcessId: Optional[int] = None
    Image: Optional[str] = None
    TargetFilename: Optional[str] = None
    CreationUtcTime: Optional[str] = None
    PreviousCreationUtcTime: Optional[str] = None
    User: Optional[str] = None

class SysmonEvent3_NetworkConnection(BaseModel):
    event_id: Literal["3"] = Field(default="3", alias="EventID")
    UtcTime: Optional[str] = None
    ProcessGuid: Optional[str] = None
    ProcessId: Optional[int] = None
    Image: Optional[str] = None
    User: Optional[str] = None
    Protocol: Optional[str] = None
    Initiated: Optional[str] = None
    SourceIsIpv6: Optional[str] = None
    SourceIp: Optional[str] = None
    SourceHostname: Optional[str] = None
    SourcePort: Optional[int] = None
    SourcePortName: Optional[str] = None
    DestinationIsIpv6: Optional[str] = None
    DestinationIp: Optional[str] = None
    DestinationHostname: Optional[str] = None
    DestinationPort: Optional[int] = None
    DestinationPortName: Optional[str] = None

class SysmonEvent4_ServiceStateChanged(BaseModel):
    event_id: Literal["4"] = Field(default="4", alias="EventID")
    UtcTime: Optional[str] = None
    State: Optional[str] = None
    Version: Optional[str] = None
    SchemaVersion: Optional[str] = None

class SysmonEvent5_ProcessTerminated(BaseModel):
    event_id: Literal["5"] = Field(default="5", alias="EventID")
    UtcTime: Optional[str] = None
    ProcessGuid: Optional[str] = None
    ProcessId: Optional[int] = None
    Image: Optional[str] = None
    User: Optional[str] = None

class SysmonEvent6_DriverLoaded(BaseModel):
    event_id: Literal["6"] = Field(default="6", alias="EventID")
    UtcTime: Optional[str] = None
    ImageLoaded: Optional[str] = None
    Hashes: Optional[str] = None
    Signed: Optional[str] = None
    Signature: Optional[str] = None
    SignatureStatus: Optional[str] = None

class SysmonEvent7_ImageLoaded(BaseModel):
    event_id: Literal["7"] = Field(default="7", alias="EventID")
    UtcTime: Optional[str] = None
    ProcessGuid: Optional[str] = None
    ProcessId: Optional[int] = None
    Image: Optional[str] = None
    ImageLoaded: Optional[str] = None
    FileVersion: Optional[str] = None
    Description: Optional[str] = None
    Product: Optional[str] = None
    Company: Optional[str] = None
    OriginalFileName: Optional[str] = None
    Hashes: Optional[str] = None
    Signed: Optional[str] = None
    Signature: Optional[str] = None
    SignatureStatus: Optional[str] = None

class SysmonEvent8_CreateRemoteThread(BaseModel):
    event_id: Literal["8"] = Field(default="8", alias="EventID")
    UtcTime: Optional[str] = None
    SourceProcessGuid: Optional[str] = None
    SourceProcessId: Optional[int] = None
    SourceImage: Optional[str] = None
    TargetProcessGuid: Optional[str] = None
    TargetProcessId: Optional[int] = None
    TargetImage: Optional[str] = None
    NewThreadId: Optional[int] = None
    StartAddress: Optional[str] = None
    StartModule: Optional[str] = None
    StartFunction: Optional[str] = None

class SysmonEvent9_RawAccessRead(BaseModel):
    event_id: Literal["9"] = Field(default="9", alias="EventID")
    UtcTime: Optional[str] = None
    ProcessGuid: Optional[str] = None
    ProcessId: Optional[int] = None
    Image: Optional[str] = None
    Device: Optional[str] = None

class SysmonEvent10_ProcessAccess(BaseModel):
    event_id: Literal["10"] = Field(default="10", alias="EventID")
    UtcTime: Optional[str] = None
    SourceProcessGuid: Optional[str] = None
    SourceProcessId: Optional[int] = None
    SourceThreadId: Optional[int] = None
    SourceImage: Optional[str] = None
    TargetProcessGuid: Optional[str] = None
    TargetProcessId: Optional[int] = None
    TargetImage: Optional[str] = None
    GrantedAccess: Optional[str] = None
    CallTrace: Optional[str] = None
    RuleName: Optional[str] = None

class SysmonEvent11_FileCreate(BaseModel):
    event_id: Literal["11"] = Field(default="11", alias="EventID")
    UtcTime: Optional[str] = None
    ProcessGuid: Optional[str] = None
    ProcessId: Optional[int] = None
    Image: Optional[str] = None
    TargetFilename: Optional[str] = None
    CreationUtcTime: Optional[str] = None
    User: Optional[str] = None

class SysmonEvent12_RegistryObjectCreateDelete(BaseModel):
    event_id: Literal["12"] = Field(default="12", alias="EventID")
    EventType: Optional[str] = None
    UtcTime: Optional[str] = None
    ProcessGuid: Optional[str] = None
    ProcessId: Optional[int] = None
    Image: Optional[str] = None
    TargetObject: Optional[str] = None
    User: Optional[str] = None

class SysmonEvent13_RegistryValueSet(BaseModel):
    event_id: Literal["13"] = Field(default="13", alias="EventID")
    EventType: Optional[str] = None
    UtcTime: Optional[str] = None
    ProcessGuid: Optional[str] = None
    ProcessId: Optional[int] = None
    Image: Optional[str] = None
    TargetObject: Optional[str] = None
    Details: Optional[str] = None
    User: Optional[str] = None

class SysmonEvent14_RegistryKeyAndValueRename(BaseModel):
    event_id: Literal["14"] = Field(default="14", alias="EventID")
    EventType: Optional[str] = None
    UtcTime: Optional[str] = None
    ProcessGuid: Optional[str] = None
    ProcessId: Optional[int] = None
    Image: Optional[str] = None
    TargetObject: Optional[str] = None
    NewName: Optional[str] = None
    User: Optional[str] = None

class SysmonEvent15_FileCreateStreamHash(BaseModel):
    event_id: Literal["15"] = Field(default="15", alias="EventID")
    UtcTime: Optional[str] = None
    ProcessGuid: Optional[str] = None
    ProcessId: Optional[int] = None
    Image: Optional[str] = None
    TargetFilename: Optional[str] = None
    CreationUtcTime: Optional[str] = None
    Hash: Optional[str] = None

class SysmonEvent16_ConfigStateChanged(BaseModel):
    event_id: Literal["16"] = Field(default="16", alias="EventID")
    UtcTime: Optional[str] = None
    Configuration: Optional[str] = None
    ConfigurationFileHash: Optional[str] = None

class SysmonEvent17_PipeCreated(BaseModel):
    event_id: Literal["17"] = Field(default="17", alias="EventID")
    EventType: Optional[str] = None
    UtcTime: Optional[str] = None
    ProcessGuid: Optional[str] = None
    ProcessId: Optional[int] = None
    PipeName: Optional[str] = None
    Image: Optional[str] = None
    User: Optional[str] = None

class SysmonEvent18_PipeConnected(BaseModel):
    event_id: Literal["18"] = Field(default="18", alias="EventID")
    EventType: Optional[str] = None
    UtcTime: Optional[str] = None
    ProcessGuid: Optional[str] = None
    ProcessId: Optional[int] = None
    PipeName: Optional[str] = None
    Image: Optional[str] = None
    User: Optional[str] = None

class SysmonEvent19_WmiEventFilter(BaseModel):
    event_id: Literal["19"] = Field(default="19", alias="EventID")
    EventType: Optional[str] = None
    UtcTime: Optional[str] = None
    Operation: Optional[str] = None
    User: Optional[str] = None
    EventNamespace: Optional[str] = None
    Name: Optional[str] = None
    Query: Optional[str] = None

class SysmonEvent20_WmiEventConsumer(BaseModel):
    event_id: Literal["20"] = Field(default="20", alias="EventID")
    EventType: Optional[str] = None
    UtcTime: Optional[str] = None
    Operation: Optional[str] = None
    User: Optional[str] = None
    Name: Optional[str] = None
    Type: Optional[str] = None
    Destination: Optional[str] = None

class SysmonEvent21_WmiEventConsumerToFilter(BaseModel):
    event_id: Literal["21"] = Field(default="21", alias="EventID")
    EventType: Optional[str] = None
    UtcTime: Optional[str] = None
    Operation: Optional[str] = None
    User: Optional[str] = None
    Consumer: Optional[str] = None
    Filter: Optional[str] = None

class SysmonEvent22_DnsEvent(BaseModel):
    event_id: Literal["22"] = Field(default="22", alias="EventID")
    UtcTime: Optional[str] = None
    ProcessGuid: Optional[str] = None
    ProcessId: Optional[int] = None
    QueryName: Optional[str] = None
    QueryStatus: Optional[int] = None
    QueryResults: Optional[str] = None
    Image: Optional[str] = None
    User: Optional[str] = None

class SysmonEvent23_FileDeleteArchived(BaseModel):
    event_id: Literal["23"] = Field(default="23", alias="EventID")
    UtcTime: Optional[str] = None
    ProcessGuid: Optional[str] = None
    ProcessId: Optional[int] = None
    Image: Optional[str] = None
    User: Optional[str] = None
    TargetFilename: Optional[str] = None
    Hashes: Optional[str] = None
    IsExecutable: Optional[str] = None
    Archived: Optional[str] = None

class SysmonEvent24_ClipboardChange(BaseModel):
    event_id: Literal["24"] = Field(default="24", alias="EventID")
    UtcTime: Optional[str] = None
    ProcessGuid: Optional[str] = None
    ProcessId: Optional[int] = None
    Image: Optional[str] = None
    User: Optional[str] = None
    ClientComputerName: Optional[str] = None
    Hashes: Optional[str] = None
    Archived: Optional[str] = None

class SysmonEvent25_ProcessTampering(BaseModel):
    event_id: Literal["25"] = Field(default="25", alias="EventID")
    UtcTime: Optional[str] = None
    ProcessGuid: Optional[str] = None
    ProcessId: Optional[int] = None
    Image: Optional[str] = None
    Type: Optional[str] = None
    User: Optional[str] = None

class SysmonEvent26_FileDeleteDetected(BaseModel):
    event_id: Literal["26"] = Field(default="26", alias="EventID")
    UtcTime: Optional[str] = None
    ProcessGuid: Optional[str] = None
    ProcessId: Optional[int] = None
    Image: Optional[str] = None
    User: Optional[str] = None
    TargetFilename: Optional[str] = None
    Hashes: Optional[str] = None
    IsExecutable: Optional[str] = None

class SysmonEvent27_FileBlockExecutable(BaseModel):
    event_id: Literal["27"] = Field(default="27", alias="EventID")
    UtcTime: Optional[str] = None
    ProcessGuid: Optional[str] = None
    ProcessId: Optional[int] = None
    Image: Optional[str] = None
    TargetFilename: Optional[str] = None
    Hashes: Optional[str] = None

class SysmonEvent28_FileBlockShredding(BaseModel):
    event_id: Literal["28"] = Field(default="28", alias="EventID")
    UtcTime: Optional[str] = None
    ProcessGuid: Optional[str] = None
    ProcessId: Optional[int] = None
    Image: Optional[str] = None
    TargetFilename: Optional[str] = None
    Hashes: Optional[str] = None

class SysmonEvent29_ProcessExecutableChanged(BaseModel):
    event_id: Literal["29"] = Field(default="29", alias="EventID")
    UtcTime: Optional[str] = None
    ProcessGuid: Optional[str] = None
    ProcessId: Optional[int] = None
    Image: Optional[str] = None
    TargetFilename: Optional[str] = None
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