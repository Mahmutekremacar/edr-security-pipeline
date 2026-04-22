import os
import time
import subprocess
import json

last_record_id = 0
log_dir = r"C:\sysmon\Logs"
os.makedirs(log_dir, exist_ok=True)

while True:
    cmd = [
        "powershell",
        "-Command",
        r"""
        [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
        Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 20 |
        Sort-Object RecordId |
        Select-Object * |
        ConvertTo-Json -Compress -Depth 10
        """
    ]

    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace"
    )

    output = result.stdout.strip()

    if output:
        try:
            events = json.loads(output)
            if isinstance(events, dict):
                events = [events]

            for event in events:
                record_id = event.get("RecordId", 0)
                if record_id > last_record_id:
                    file_name = f"sysmon-event-{record_id}-{int(time.time() * 1000)}.json"
                    event_file = os.path.join(log_dir, file_name)
                    with open(event_file, "w", encoding="utf-8") as event_fd:
                        json.dump(event, event_fd, ensure_ascii=False, indent=2)
                    last_record_id = record_id
        except Exception as e:
            print("Fehler:", e)
            print(output)

    time.sleep(1)