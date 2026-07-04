@echo off
cd /d "%~dp0"
SETLOCAL EnableDelayedExpansion

:: 1. PRÜFUNG AUF ADMIN-RECHTE
openfiles >nul 2>&1
if %errorlevel% NEQ 0 (
    echo [!] BITTE ALS ADMINISTRATOR AUSFUEHREN 
    pause
    exit /b
)

echo [*] Admin-Rechte bestatigt.
set "SYSMON_EXE=sysmon64.exe"
set "CONFIG_FILE=sysmon_config.xml"

:: 2. SYSMON_CONFIG.XML ZEILE FÜR ZEILE ERSTELLEN
echo ^<Sysmon schemaversion="4.90"^> > %CONFIG_FILE%
echo   ^<HashAlgorithms^>md5,sha256,imphash^</HashAlgorithms^> >> %CONFIG_FILE%
echo   ^<CheckRevocation/^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo   ^<EventFiltering^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo     ^<RuleGroup groupRelation="or"^> >> %CONFIG_FILE%
echo       ^<ProcessCreate onmatch="include"^> >> %CONFIG_FILE%
echo         ^<Image condition="end with"^>\cmd.exe^</Image^> >> %CONFIG_FILE%
echo         ^<Image condition="end with"^>\powershell.exe^</Image^> >> %CONFIG_FILE%
echo         ^<Image condition="end with"^>\wscript.exe^</Image^> >> %CONFIG_FILE%
echo         ^<Image condition="end with"^>\cscript.exe^</Image^> >> %CONFIG_FILE%
echo         ^<Image condition="end with"^>\certutil.exe^</Image^> >> %CONFIG_FILE%
echo         ^<Image condition="end with"^>\regsvr32.exe^</Image^> >> %CONFIG_FILE%
echo         ^<CommandLine condition="contains"^>-encodedcommand^</CommandLine^> >> %CONFIG_FILE%
echo         ^<CurrentDirectory condition="begin with"^>C:\Users\Public^</CurrentDirectory^> >> %CONFIG_FILE%
echo         ^<CurrentDirectory condition="begin with"^>C:\Windows\Temp^</CurrentDirectory^> >> %CONFIG_FILE%
echo       ^</ProcessCreate^> >> %CONFIG_FILE%
echo     ^</RuleGroup^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo     ^<RuleGroup groupRelation="or"^> >> %CONFIG_FILE%
echo       ^<FileCreateTime onmatch="include"^> >> %CONFIG_FILE%
echo         ^<Image condition="begin with"^>C:\Users^</Image^> >> %CONFIG_FILE%
echo         ^<Image condition="begin with"^>C:\Windows\Temp^</Image^> >> %CONFIG_FILE%
echo       ^</FileCreateTime^> >> %CONFIG_FILE%
echo     ^</RuleGroup^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo     ^<RuleGroup groupRelation="or"^> >> %CONFIG_FILE%
echo       ^<NetworkConnect onmatch="exclude"^> >> %CONFIG_FILE%
echo         ^<DestinationIp condition="is"^>224.0.0.252^</DestinationIp^> >> %CONFIG_FILE%
echo         ^<DestinationIp condition="is"^>255.255.255.255^</DestinationIp^> >> %CONFIG_FILE%
echo         ^<DestinationIp condition="is"^>127.0.0.1^</DestinationIp^> >> %CONFIG_FILE%
echo         ^<DestinationIp condition="is"^>::1^</DestinationIp^> >> %CONFIG_FILE%
echo       ^</NetworkConnect^> >> %CONFIG_FILE%
echo     ^</RuleGroup^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo     ^<RuleGroup groupRelation="or"^> >> %CONFIG_FILE%
echo       ^<ProcessTerminate onmatch="include"^> >> %CONFIG_FILE%
echo         ^<Image condition="end with"^>\security_agent.exe^</Image^> >> %CONFIG_FILE%
echo       ^</ProcessTerminate^> >> %CONFIG_FILE%
echo     ^</RuleGroup^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo     ^<RuleGroup groupRelation="or"^> >> %CONFIG_FILE%
echo       ^<DriverLoad onmatch="exclude"^> >> %CONFIG_FILE%
echo         ^<Signed condition="is"^>true^</Signed^> >> %CONFIG_FILE%
echo       ^</DriverLoad^> >> %CONFIG_FILE%
echo     ^</RuleGroup^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo     ^<RuleGroup groupRelation="or"^> >> %CONFIG_FILE%
echo       ^<ImageLoad onmatch="include"^> >> %CONFIG_FILE%
echo         ^<Image condition="end with"^>\amsi.dll^</Image^> >> %CONFIG_FILE%
echo         ^<ImageLoaded condition="begin with"^>C:\Users\Public^</ImageLoaded^> >> %CONFIG_FILE%
echo       ^</ImageLoad^> >> %CONFIG_FILE%
echo     ^</RuleGroup^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo     ^<RuleGroup groupRelation="or"^> >> %CONFIG_FILE%
echo       ^<CreateRemoteThread onmatch="exclude"^> >> %CONFIG_FILE%
echo       ^</CreateRemoteThread^> >> %CONFIG_FILE%
echo     ^</RuleGroup^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo     ^<RuleGroup groupRelation="or"^> >> %CONFIG_FILE%
echo       ^<RawAccessRead onmatch="include"^> >> %CONFIG_FILE%
echo         ^<Device condition="contains"^>HarddiskVolume^</Device^> >> %CONFIG_FILE%
echo       ^</RawAccessRead^> >> %CONFIG_FILE%
echo     ^</RuleGroup^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo     ^<RuleGroup groupRelation="or"^> >> %CONFIG_FILE%
echo       ^<ProcessAccess onmatch="include"^> >> %CONFIG_FILE%
echo         ^<TargetImage condition="end with"^>\lsass.exe^</TargetImage^> >> %CONFIG_FILE%
echo       ^</ProcessAccess^> >> %CONFIG_FILE%
echo     ^</RuleGroup^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo     ^<RuleGroup groupRelation="or"^> >> %CONFIG_FILE%
echo       ^<FileCreate onmatch="include"^> >> %CONFIG_FILE%
echo         ^<TargetFilename condition="end with"^>.exe^</TargetFilename^> >> %CONFIG_FILE%
echo         ^<TargetFilename condition="end with"^>.ps1^</TargetFilename^> >> %CONFIG_FILE%
echo         ^<TargetFilename condition="end with"^>.bat^</TargetFilename^> >> %CONFIG_FILE%
echo       ^</FileCreate^> >> %CONFIG_FILE%
echo     ^</RuleGroup^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo     ^<RuleGroup groupRelation="or"^> >> %CONFIG_FILE%
echo       ^<RegistryEvent onmatch="include"^> >> %CONFIG_FILE%
echo         ^<TargetObject condition="contains"^>CurrentVersion\Run^</TargetObject^> >> %CONFIG_FILE%
echo         ^<TargetObject condition="contains"^>CurrentVersion\RunOnce^</TargetObject^> >> %CONFIG_FILE%
echo         ^<TargetObject condition="contains"^>Group Policy^</TargetObject^> >> %CONFIG_FILE%
echo         ^<TargetObject condition="contains"^>Windows NT\CurrentVersion\Image File Execution Options^</TargetObject^> >> %CONFIG_FILE%
echo       ^</RegistryEvent^> >> %CONFIG_FILE%
echo     ^</RuleGroup^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo     ^<RuleGroup groupRelation="or"^> >> %CONFIG_FILE%
echo       ^<FileCreateStreamHash onmatch="include"^> >> %CONFIG_FILE%
echo         ^<TargetFilename condition="contains"^>Zone.Identifier^</TargetFilename^> >> %CONFIG_FILE%
echo       ^</FileCreateStreamHash^> >> %CONFIG_FILE%
echo     ^</RuleGroup^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo     ^<RuleGroup groupRelation="or"^> >> %CONFIG_FILE%
echo       ^<PipeEvent onmatch="include"^> >> %CONFIG_FILE%
echo         ^<PipeName condition="begin with"^>\^</PipeName^> >> %CONFIG_FILE%
echo       ^</PipeEvent^> >> %CONFIG_FILE%
echo       ^<PipeEvent onmatch="exclude"^> >> %CONFIG_FILE%
echo         ^<PipeName condition="contains"^>anonymous^</PipeName^> >> %CONFIG_FILE%
echo       ^</PipeEvent^> >> %CONFIG_FILE%
echo     ^</RuleGroup^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo     ^<RuleGroup groupRelation="or"^> >> %CONFIG_FILE%
echo       ^<WmiEvent onmatch="include"^> >> %CONFIG_FILE%
echo         ^<Operation condition="is"^>Created^</Operation^> >> %CONFIG_FILE%
echo       ^</WmiEvent^> >> %CONFIG_FILE%
echo     ^</RuleGroup^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo     ^<RuleGroup groupRelation="or"^> >> %CONFIG_FILE%
echo       ^<DnsQuery onmatch="include"^> >> %CONFIG_FILE%
echo         ^<QueryName condition="end with"^>.onion^</QueryName^> >> %CONFIG_FILE%
echo         ^<QueryName condition="end with"^>.xyz^</QueryName^> >> %CONFIG_FILE%
echo       ^</DnsQuery^> >> %CONFIG_FILE%
echo       ^<DnsQuery onmatch="exclude"^> >> %CONFIG_FILE%
echo         ^<QueryName condition="end with"^>.microsoft.com^</QueryName^> >> %CONFIG_FILE%
echo         ^<QueryName condition="end with"^>.local^</QueryName^> >> %CONFIG_FILE%
echo       ^</DnsQuery^> >> %CONFIG_FILE%
echo     ^</RuleGroup^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo     ^<RuleGroup groupRelation="or"^> >> %CONFIG_FILE%
echo       ^<FileDelete onmatch="include"^> >> %CONFIG_FILE%
echo         ^<TargetFilename condition="begin with"^>C:\Users^</TargetFilename^> >> %CONFIG_FILE%
echo       ^</FileDelete^> >> %CONFIG_FILE%
echo     ^</RuleGroup^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo     ^<RuleGroup groupRelation="or"^> >> %CONFIG_FILE%
echo       ^<ClipboardChange onmatch="include"^> >> %CONFIG_FILE%
echo         ^<Image condition="end with"^>\powershell.exe^</Image^> >> %CONFIG_FILE%
echo         ^<Image condition="end with"^>\cmd.exe^</Image^> >> %CONFIG_FILE%
echo       ^</ClipboardChange^> >> %CONFIG_FILE%
echo     ^</RuleGroup^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo     ^<RuleGroup groupRelation="or"^> >> %CONFIG_FILE%
echo       ^<ProcessTampering onmatch="include"^> >> %CONFIG_FILE%
echo         ^<Type condition="is"^>Image is replaced^</Type^> >> %CONFIG_FILE%
echo       ^</ProcessTampering^> >> %CONFIG_FILE%
echo     ^</RuleGroup^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo     ^<RuleGroup groupRelation="or"^> >> %CONFIG_FILE%
echo       ^<FileDeleteDetected onmatch="include"^> >> %CONFIG_FILE%
echo         ^<TargetFilename condition="end with"^>.log^</TargetFilename^> >> %CONFIG_FILE%
echo       ^</FileDeleteDetected^> >> %CONFIG_FILE%
echo     ^</RuleGroup^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo     ^<RuleGroup groupRelation="or"^> >> %CONFIG_FILE%
echo       ^<FileBlockExecutable onmatch="include"^> >> %CONFIG_FILE%
echo         ^<TargetFilename condition="begin with"^>C:\Users\Public^</TargetFilename^> >> %CONFIG_FILE%
echo       ^</FileBlockExecutable^> >> %CONFIG_FILE%
echo     ^</RuleGroup^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo     ^<RuleGroup groupRelation="or"^> >> %CONFIG_FILE%
echo       ^<FileBlockShredding onmatch="include"^> >> %CONFIG_FILE%
echo         ^<TargetFilename condition="begin with"^>C:\^</TargetFilename^> >> %CONFIG_FILE%
echo       ^</FileBlockShredding^> >> %CONFIG_FILE%
echo     ^</RuleGroup^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo     ^<RuleGroup groupRelation="or"^> >> %CONFIG_FILE%
echo       ^<ProcessExecutableChanged onmatch="include"^> >> %CONFIG_FILE%
echo         ^<TargetFilename condition="begin with"^>C:\Windows^</TargetFilename^> >> %CONFIG_FILE%
echo       ^</ProcessExecutableChanged^> >> %CONFIG_FILE%
echo     ^</RuleGroup^> >> %CONFIG_FILE%
echo. >> %CONFIG_FILE%
echo   ^</EventFiltering^> >> %CONFIG_FILE%
echo ^</Sysmon^> >> %CONFIG_FILE%

echo [*] Konfigurationsdatei erfolgreich erstellt.

:: 3. SYSMON INSTALLIEREN ODER CONFIG LADEN
if not exist %SYSMON_EXE% (
    echo [!] FEHLER: %SYSMON_EXE% fehlt im Ordner!
    pause
    exit /b
)

sc query "Sysmon64" >nul 2>&1
if %errorlevel% EQU 0 (
    echo [*] Aktualisiere Konfiguration...
    %SYSMON_EXE% -c %CONFIG_FILE%
) else (
    echo [*] Installiere Sysmon...
    %SYSMON_EXE% -accepteula -i %CONFIG_FILE%
)

echo [FERTIG]
pause