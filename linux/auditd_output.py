
import subprocess
import threading
import re
from collections import deque
import datetime
import platform
import time


def _parse_event_raw(line):
    #type="xxx" 
    events_raw = {}
    match = re.search(r'type=(\S+)', line) #msg=audit(1778935788.673:801)
    event_type = match.group(1) if match else "UNKNOWN"

    match_id = re.search(r'msg=audit\((\d+\.\d+):(\d+)\)', line)
    timestamp = None
    audit_id = None
    if match_id: 
        time = float(match_id.group(1))
        timestamp = datetime.fromtimestamp(time).isoformat()
        audit_id = match_id.group(2)

    match_data_pairs = re.findall(r'(\w+)=(?:\"([^\"]*)\"|(\S+))', line)
    # key = uid  val_quoted = 1000 val_unquoted = none 
    # exe=" /home/doreben/.local/share/firefoxpwa/runtime/firefox-bin"

    #   typ, ohne binde, mit binde
    # variable = input_true if bedingung true else input_false
    for key, val_quoted, val_unquoted in match_data_pairs:
        if key not in ['type', 'msg']:
            events_raw[key] = val_quoted if val_quoted else val_unquoted

    return {
        "event_type": event_type,
        "os_type" : self.os_type, 
        "record_id": audit_id,
        "event_id": event_type,
        "timestamp": timestamp,
        "event_data": events_raw
    }

class Auditd:
    def __init__(self):
        """ """
        self.backlog = []
        self.lock = threading.Lock()
        self.os_type = platform.system() + " " + platform.release()
        self.reader_thread = None
        self.running = False
        self.ids = deque(maxlen=1000)
        

    def scanner(self):
        try:
            self.running = True
            self.reader_thread = threading.Thread(target=self.linux_evt_callback, daemon=True) #Thread(target=Methode)
            self.reader_thread.start()
        except Exception as e:
            print(f"Couldn't start Reader-Thread Error: {e}")
            #sterben


    def _get_event_via_ausearch(self, audit_id):
        try:
            cmd = ["ausearch", "-a", str(audit_id), "-raw"]
            process = subprocess.Popen(cmd, stderr=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
            #Type asdsdadsaa audit  audit \n id 125214412 var \n event data....
            
            events_raw = {}
            event_type = "UNKNOWN"
            timestamp = None
            
            #process.stdout.strip().split(\n)
            # Type asdsdadsaa audit 
            # id 1829312461
            # 1421291
            # ...
            for line in process.stdout.strip().split('\n'):
                if not line:
                    continue
                parsed = _parse_event_raw(line)
                #aggregieren
                if event_type == "UNKNOWN":
                    event_type = parsed['event_type']
                if parsed['timestamp']:
                    timestamp = parsed['timestamp']

                events_raw.update(parsed['event_data'])

            return {
                    'event_type': event_type,
                    'record_id': audit_id,
                    'event_id': event_type,
                    'timestamp': timestamp,
                    'EventData': events_raw
            }
            
        except Exception as e:
            print(f"Couldnt get Event with ausearch: {e}")
            return None

    def linux_evt_callback(self):
        try:
            cmd = ["tail", "-f", "-n", "0", "/var/log/audit/audit.log"]
            process = subprocess.Popen(cmd, stderr=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
            while self.running:
                print("before read line")
                line = process.stdout.readline()
                print(line)
                if not line:
                    break
                line = line.strip()
                match = re.search(r'msg=audit\((\d+\.\d+):(\d+)\)', line)

                if match:
                    audit_id = match.group(2)

                    if audit_id in self.ids:
                        continue
                    self.ids.append(audit_id)
                    
                    event_data = self._get_event_via_ausearch(audit_id)
                    
                    if event_data:
                        with self.lock:
                            self.backlog.append(event_data)
                
                
        except Exception as e:
            print(f"Callback error")
    
    def get_backlog(self):
        with self.lock:
            extracted_data = list(self.backlog)
            self.backlog.clear()
        return extracted_data
    
    def stop(self):
        self.running = False

    
if __name__ == "__main__":
    auditd = Auditd()
    auditd.scanner()
    try:
        while True:
            time.sleep(1)
            events = auditd.get_backlog()
            for event in events:
                print(event)
    except KeyboardInterrupt:
        print("Stopping...")
        auditd.stop()