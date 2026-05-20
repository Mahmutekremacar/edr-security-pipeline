import time
from eventscanner import EventScanner  # Import your real scanner
from client import BackendClient       # Import your network sender

def run_sensor():
    print("Starting REAL EDR sensor. Listening for events...")
    
    # 1. Initialize your components
    scanner = EventScanner()
    
    # 2. Make sure this URL perfectly matches your FastAPI router!
    # (Check your backend router.py to see exactly what this path should be)
    client = BackendClient(base_url="http://192.168.100.88:8000/api/ingest/json/Client_84") 

    while True:
        try:
            # 3. Get the real Windows Event Viewer delta
            new_logs = scanner.get_recent_events() 
            
            if new_logs:
                print(f"Found {len(new_logs)} new events! Sending to server...")
                # 4. Send the real logs to the server
                client.send_data(new_logs) 
                
            time.sleep(2) # Check for new logs every 2 seconds
            
        except KeyboardInterrupt:
            print("Shutting down sensor...")
            break
        except Exception as e:
            print(f"Error: {e}")
            time.sleep(5)

if __name__ == "__main__":
    run_sensor()