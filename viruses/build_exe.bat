@echo off
:: ============================================================
:: Build all virus simulations to standalone .exe with PyInstaller
:: Run this once on the Windows client machine.
:: Output: viruses\dist\*.exe
:: ============================================================

echo [build] Installing PyInstaller if not present...
pip install pyinstaller --quiet

set SCRIPTS=c2_beacon.py encoded_powershell.py registry_persistence.py lolbin_certutil.py defender_disable.py obfuscated_cmd.py lsass_access.py run_all.py

for %%f in (%SCRIPTS%) do (
    echo [build] Compiling %%f ...
    pyinstaller --onefile --console "%%f" --distpath dist --workpath build\%%~nf --specpath build
)

echo.
echo [build] Done. Executables are in viruses\dist\
echo [build] Run individually:  dist\c2_beacon.exe 192.168.100.53
echo [build] Run full suite:    dist\run_all.exe   192.168.100.53
