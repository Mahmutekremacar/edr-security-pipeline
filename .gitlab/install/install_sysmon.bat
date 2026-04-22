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
:: Das ">" erstellt die Datei neu, ">>" fuegt Zeilen hinzu.
echo ^<Sysmon schemaversion="4.90"^> > %CONFIG_FILE%
echo   ^<HashAlgorithms^>SHA256,IMPHASH^</HashAlgorithms^> >> %CONFIG_FILE%
echo   ^<EventFiltering^> >> %CONFIG_FILE%
echo     ^<ProcessCreate onmatch="include"^> >> %CONFIG_FILE%
echo       ^<ParentImage condition="begin with"^>C:\^</ParentImage^> >> %CONFIG_FILE%
echo     ^</ProcessCreate^> >> %CONFIG_FILE%
echo     ^<NetworkConnect onmatch="include"^> >> %CONFIG_FILE%
echo       ^<DestinationPort condition="is"^>443^</DestinationPort^> >> %CONFIG_FILE%
echo       ^<DestinationPort condition="is"^>80^</DestinationPort^> >> %CONFIG_FILE%
echo       ^<DestinationPort condition="is"^>53^</DestinationPort^> >> %CONFIG_FILE%
echo     ^</NetworkConnect^> >> %CONFIG_FILE%
echo     ^<ImageLoad onmatch="include"^> >> %CONFIG_FILE%
echo       ^<ImageLoaded condition="contains"^>\Temp\^</ImageLoaded^> >> %CONFIG_FILE%
echo       ^<ImageLoaded condition="contains"^>\AppData\^</ImageLoaded^> >> %CONFIG_FILE%
echo     ^</ImageLoad^> >> %CONFIG_FILE%
echo     ^<CreateRemoteThread onmatch="include"^> >> %CONFIG_FILE%
echo       ^<TargetImage condition="end with"^>explorer.exe^</TargetImage^> >> %CONFIG_FILE%
echo       ^<TargetImage condition="end with"^>svchost.exe^</TargetImage^> >> %CONFIG_FILE%
echo       ^<TargetImage condition="end with"^>lsass.exe^</TargetImage^> >> %CONFIG_FILE%
echo     ^</CreateRemoteThread^> >> %CONFIG_FILE%
echo     ^<ProcessAccess onmatch="include"^> >> %CONFIG_FILE%
echo       ^<TargetImage condition="end with"^>lsass.exe^</TargetImage^> >> %CONFIG_FILE%
echo     ^</ProcessAccess^> >> %CONFIG_FILE%
echo     ^<FileCreate onmatch="include"^> >> %CONFIG_FILE%
echo       ^<TargetFilename condition="contains"^>\AppData\Roaming\^</TargetFilename^> >> %CONFIG_FILE%
echo       ^<TargetFilename condition="contains"^>\Temp\^</TargetFilename^> >> %CONFIG_FILE%
echo     ^</FileCreate^> >> %CONFIG_FILE%
echo     ^<DnsQuery onmatch="include" /^> >> %CONFIG_FILE%
echo     ^<PipeEvent onmatch="include" /^> >> %CONFIG_FILE%
echo     ^<ProcessTampering onmatch="include" /^> >> %CONFIG_FILE%
echo     ^<FileDelete onmatch="include" /^> >> %CONFIG_FILE%
echo   ^</EventFiltering^> >> %CONFIG_FILE%
echo ^</Sysmon^> >> %CONFIG_FILE%

echo [*] Konfigurationsdatei erfolgreich erstellt.

:: 3. SYSMON INSTALLIEREN ODER CONFIG LADEN [cite: 4]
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