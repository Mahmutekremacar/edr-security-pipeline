import requests
import time
import socket
from linux.auditd_output import Auditd
from src.agent.logger import LocalLogger
# use:
#       - you have to be in venv environment
#       - you should be in the projectfolder/above linux folder  /(projectfolder/linux/auditd_client)
#       - command: sudo .venv/bin/python -m linux.auditd_client  
#                       (venv path)          (path to auditd_client)
def run_agent():
    scanner = Auditd()
    local_logger = LocalLogger()
    
    client_id = "client_03"
    hostname = socket.gethostname()
    backend_url = f"http://192.168.100.53:8000/api/ingest/json/{client_id}?hostname={hostname}"

    # Start background event subscriptions
    scanner.scanner()
    print(f"EDR Agent initialized. Live push streaming active to: {backend_url}")

    while True:
        # Fetch asynchronously collected events
        events = scanner.get_backlog()
        
        if events:
            for event in events:
                local_logger.log(event)
            
            payload = {"source": "Linux_Auditd", "messages": events}
            #print(payload["messages"])
            #print(payload)
            
            try:
                response = requests.post(backend_url, json=payload, timeout=20)
                if response.status_code == 200:
                    print(f"Success: Sent {len(events)} events. Newest RecordID: {events[-1]['record_id']}")
                else:
                    print(f"Server Warning: Status code {response.status_code}")
                    print(response.text)
            except Exception as e:
                print(f"Transmission Error: Unable to reach backend. {e}")
        
        # Poll backlog every second
        time.sleep(1)

if __name__ == "__main__":
    run_agent()