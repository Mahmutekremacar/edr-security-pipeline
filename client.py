import requests
import time
import json
from EventCollector import EventCollector
from logger import LocalLogger

def run_agent():
    """
    Main loop for the EDR agent. Collects events, 
    logs them locally, and sends them as NDJSON to the backend.
    """
    collector = EventCollector()
    local_logger = LocalLogger()
    
    # Configuration
    client_id = "client_01"
    backend_url = f"http://127.0.0.1:8000/ingest/ndjson/{client_id}"
    
    print(f"EDR Agent initialized. Sending data to: {backend_url}")

    while True:
        # 1. Extract data from the system logs (e.g., 5 events per cycle)
        events = collector.get_recent_events(max_events=5)
        
        if events:
            # 2. Local Logging (Individual events for the JSONL file)
            for event in events:
                local_logger.log(event)
            
            # 3. Prepare NDJSON Batch
            # Convert each event to a JSON string and join them with newlines
            ndjson_payload = "\n".join([json.dumps(e) for e in events]) + "\n"
            
            try:
                # 4. Transmit as RAW DATA
                # This matches the backend's 'request.body()' + '.split("\n")' logic
                response = requests.post(
                    backend_url, 
                    data=ndjson_payload, 
                    headers={'Content-Type': 'application/x-ndjson'},
                    timeout=5
                )
                
                if response.status_code == 200:
                    last_id = events[0].get('record_id') if events else "N/A"
                    print(f"Success: Transmitted batch of {len(events)} events. Newest RecordID: {last_id}")
                else:
                    print(f"Server Warning: Received status code {response.status_code}")
                    
            except Exception as e:
                print(f"Transmission Error: Unable to reach backend. {e}")
        
        # Wait for 10 seconds before the next polling cycle
        time.sleep(10)

if __name__ == "__main__":
    run_agent()