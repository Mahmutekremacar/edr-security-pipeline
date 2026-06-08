import requests
import time
import socket
from eventscanner import EventScanner

# --- CONFIGURATION ---
BACKEND_IP = "192.168.100.53"
client_id = socket.gethostname()
BACKEND_URL = f"http://{BACKEND_IP}:8000/api/ingest/json/{client_id}"
POLL_INTERVAL = 2   # seconds between drain cycles
BATCH_SIZE = 50     # max events per POST


def drain_and_ship(scanner: EventScanner):
    """Pull events from the scanner backlog and forward them to the backend."""
    events = scanner.get_backlog()
    if not events:
        return

    # Map eventscanner output to the SysmonLog schema (EventData, not event_data)
    messages = []
    for ev in events:
        messages.append({
            "event_type": "sysmon",
            "record_id": ev.get("record_id"),
            "event_id": ev.get("event_id"),
            "timestamp": ev.get("timestamp"),
            "EventData": ev.get("event_data") or {},
        })

    for i in range(0, len(messages), BATCH_SIZE):
        batch = messages[i: i + BATCH_SIZE]
        try:
            response = requests.post(
                BACKEND_URL,
                json={"source": client_id, "messages": batch},
                timeout=5,
            )
            if response.status_code == 422:
                print(f"[-] Backend rejected batch: {response.text}")
            else:
                print(f"[+] Shipped {len(batch)} sysmon events -> HTTP {response.status_code}")
        except requests.exceptions.ConnectionError:
            print(f"[!] Cannot reach backend at {BACKEND_IP}. Is FastAPI running?")
        except Exception as e:
            print(f"[!] Unexpected error while shipping: {e}")


def run_sensor():
    print(f"[*] Starting EDR Sensor on {client_id} ...")
    print(f"[*] Backend: {BACKEND_URL}")

    scanner = EventScanner()
    scanner.scanner()   # subscribe to all configured Windows event log channels
    print("[*] Subscribed to Sysmon + Windows event channels. Streaming ...")

    while True:
        time.sleep(POLL_INTERVAL)
        drain_and_ship(scanner)


if __name__ == "__main__":
    run_sensor()
