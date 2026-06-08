import requests
import time
import random
import socket

# --- CONFIGURATION ---
BACKEND_IP = "192.168.100.53"
client_id = socket.gethostname()
BACKEND_URL = f"http://{BACKEND_IP}:8000/api/ingest/json/{client_id}"


def generate_mock_data():
    """Generates random telemetry, occasionally injecting poisoned data."""
    is_anomaly = random.random() < 0.15

    if random.choice(["network", "system"]) == "network":
        return {
            "event_type": "network",
            "source_ip": f"192.168.1.{random.randint(2, 254)}",
            "dest_ip": f"10.0.0.{random.randint(1, 100)}",
            "source_port": random.randint(1024, 65535),
            "dest_port": 4444 if is_anomaly else random.choice([80, 443, 8080]),
            "protocol": "TCP"
        }
    else:
        return {
            "event_type": "system",
            "process_name": random.choice(["chrome", "svchost", "explorer", "cmd", "unknown_process"]),
            "memory_usage_mb": round(random.uniform(550.0, 900.0) if is_anomaly else random.uniform(50.0, 200.0), 2)
        }


def run_sensor():
    """Mock-only continuous loop for local connection testing."""
    print(f"[*] Starting MOCK EDR Sensor on {client_id}...")
    print(f"[*] Target Backend: {BACKEND_URL}")

    while True:
        try:
            mock_payload = generate_mock_data()
            response = requests.post(BACKEND_URL, json={"messages": [mock_payload]}, timeout=2)

            if response.status_code == 422:
                print(f"[-] FastAPI rejected the data. Reason: {response.text}")
            else:
                print(f"[+] Shipped 1 mock event. Server returned: {response.status_code}")

        except requests.exceptions.ConnectionError:
            print(f"[!] Connection to {BACKEND_IP} failed. Is FastAPI running?")
        except Exception as e:
            print(f"[!] Unexpected Error: {e}")

        time.sleep(3)


if __name__ == "__main__":
    run_sensor()











# import requests
# import time
# import random
# import socket
# import win32evtlog
# import xml.etree.ElementTree as ET
#
# # --- CONFIGURATION ---
# # BACKEND_IP = "192.168.100.88"
# BACKEND_IP = "127.0.0.1"
# client_id = socket.gethostname()
# # Matches your FastAPI ingest.py route: /api/ingest/json/{client_id}
# BACKEND_URL = f"http://{BACKEND_IP}:8000/api/ingest/json/{client_id}"
#
#
# def parse_sysmon_event(xml_string):
#     """Parses the raw xml of SYSMON event into a Python dict."""
#     try:
#         root = ET.fromstring(xml_string)
#         ns = {'e': 'http://schemas.microsoft.com/win/2004/08/events/event'}
#         event_data = {}
#
#         system_node = root.find('e:System', ns)
#         if system_node is not None:
#             event_data['EventID'] = system_node.find('e:EventID', ns).text
#             event_data['Provider'] = system_node.find('e:Provider', ns).get('Name')
#             event_data['Computer'] = system_node.find('e:Computer', ns).text
#
#             record_id = system_node.find('e:EventRecordID', ns)
#             if record_id is not None:
#                 event_data['EventRecordID'] = int(record_id.text)
#
#         event_data_node = root.find('e:EventData', ns)
#         if event_data_node is not None:
#             for data in event_data_node.findall('e:Data', ns):
#                 name = data.get('Name')
#                 value = data.text
#                 if name:
#                     event_data[name] = value
#
#         return event_data
#     except Exception as e:
#         print(f"[-] Error parsing XML: {e}")
#         return None
#
#
# def generate_mock_data():
#     """Generates random telemetry, occasionally injecting poisoned data."""
#     is_anomaly = random.random() < 0.15
#
#     if random.choice(["network", "system"]) == "network":
#         return {
#             "event_type": "network",
#             "source_ip": f"192.168.1.{random.randint(2, 254)}",
#             "dest_ip": f"10.0.0.{random.randint(1, 100)}",
#             "source_port": random.randint(1024, 65535),
#             "dest_port": 4444 if is_anomaly else random.choice([80, 443, 8080]),
#             "protocol": "TCP"
#         }
#     else:
#         return {
#             "event_type": "system",
#             "process_name": random.choice(["chrome", "svchost", "explorer", "cmd", "unknown_process"]),
#             "memory_usage_mb": round(random.uniform(550.0, 900.0) if is_anomaly else random.uniform(50.0, 200.0), 2)
#         }
#
#
# def run_sensor():
#     """Continuous loop to monitor and forward live Sysmon events."""
#     print(f"[*] Starting EDR Sensor on {client_id}...")
#     print(f"[*] Target Backend: {BACKEND_URL}")
#
#     last_record_id = 0
#     try:
#         query_handle = win32evtlog.EvtQuery("Microsoft-Windows-Sysmon/Operational",
#                                             win32evtlog.EvtQueryReverseDirection, "*")
#         events = win32evtlog.EvtNext(query_handle, 1)
#         if events:
#             xml_str = win32evtlog.EvtRender(events[0], win32evtlog.EvtRenderEventXml)
#             parsed_event = parse_sysmon_event(xml_str)
#             if parsed_event and 'EventRecordID' in parsed_event:
#                 last_record_id = parsed_event['EventRecordID']
#                 print(f"[*] Tailing Sysmon logs starting from Record ID: {last_record_id}")
#     except Exception as e:
#         print(f"[!] Sysmon initialization error: {e}")
#         return
#
#     while True:
#         try:
#             # 1. GENERATE AND SEND MOCK DATA (20% chance per loop)
#             if random.random() < 0.2:
#                 mock_payload = generate_mock_data()
#                 # Wrap it in an "events" list to match your IngestBatchRequest schema
#                 requests.post(BACKEND_URL, json={"events": [mock_payload]}, timeout=2)
#
#             # 2. PROCESS LIVE SYSMON DATA
#             query_string = f"*[System[EventRecordID > {last_record_id}]]"
#             query_handle = win32evtlog.EvtQuery("Microsoft-Windows-Sysmon/Operational",
#                                                 win32evtlog.EvtQueryForwardDirection, query_string)
#
#             while True:
#                 events = win32evtlog.EvtNext(query_handle, 10)
#                 if not events:
#                     break
#
#                 batch_events = []
#                 for event in events:
#                     xml_str = win32evtlog.EvtRender(event, win32evtlog.EvtRenderEventXml)
#                     payload = parse_sysmon_event(xml_str)
#
#                     if payload:
#                         if 'EventRecordID' in payload and payload['EventRecordID'] > last_record_id:
#                             last_record_id = payload['EventRecordID']
#
#                         payload["event_type"] = "sysmon"
#                         batch_events.append(payload)
#
#                 if batch_events:
#                     try:
#                         response = requests.post(BACKEND_URL, json={"events": batch_events}, timeout=2)
#                         print(f"[+] Shipped {len(batch_events)} events. Server: {response.status_code}")
#                     except requests.exceptions.ConnectionError:
#                         print(f"[!] Connection to {BACKEND_IP} failed. Is FastAPI running?")
#
#             time.sleep(2)
#
#         except Exception as e:
#             print(f"[!] Error in main loop: {e}")
#             time.sleep(5)
#
#
# if __name__ == "__main__":
#     run_sensor()