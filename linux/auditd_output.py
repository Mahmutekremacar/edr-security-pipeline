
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
        timestamp = datetime.date.fromtimestamp(time).isoformat()
        audit_id = match_id.group(2)


    match_data_pairs = re.findall(r'(\w+)=(?:\"([^\"]*)\"|(\S+))', line)
    # key = uid  val_quoted = 1000 val_unquoted = none 
    # exe=" /home/doreben/.local/share/firefoxpwa/runtime/firefox-bin"

    #   typ, ohne binde, mit binde
    # variable = input_true if bedingung true else input_false
    for key, val_quoted, val_unquoted in match_data_pairs:
        
        val = val_quoted if val_quoted else val_unquoted

        if key == 'msg' and val.startswith('audit('):
            continue
        events_raw[key] = val
        

    return {
        "event_type": event_type,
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
            cmd = ["stdbuf","-oL","ausearch", "-a", str(audit_id), "--raw"]
            process = subprocess.Popen(cmd, stderr=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
            #Type asdsdadsaa audit  audit \n id 125214412 var \n event data....
            
            stdout, stderr = process.communicate()
            events_raw = {}
            event_type = "UNKNOWN"
            timestamp = None
            
            #process.stdout.strip().split(\n)
            # Type asdsdadsaa audit 
            # id 1829312461
            # 1421291
            # ...
            for line in stdout.strip().split('\n'):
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
            cmd = ["stdbuf","-oL","tail", "-f", "-n", "0", "/var/log/audit/audit.log"]
            process = subprocess.Popen(cmd, stderr=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
            last_checked = time.time()
            active_events = {}
            while self.running:
                
                line = process.stdout.readline().strip('\n')

                if not line and process.poll() is not None:
                    break

                line = line.strip()
                if not line:
                    continue
                parsed = _parse_event_raw(line)
                
                if not parsed:
                    print(f" callback:line  has not been parsed")
                    continue

                audit_id = parsed['record_id']
                current_time = time.time()
                #events are parsed
                #but not in nice format yet
                #print(parsed)
                if audit_id not in active_events:
                    active_events[audit_id] = {
                        'event_type': parsed['event_type'],
                        'record_id': audit_id,
                        'timestamp': parsed['timestamp'],
                        'EventData': {
                            'lastSeen': current_time
                        },
                    }

                #output is still there (even mock-event)
                #problem probably: active events -> backlog
                
                #update() is a problem here i think
                active_events[audit_id]['EventData'].update(parsed['event_data']) 
                active_events[audit_id]['EventData']['lastSeen'] = current_time
                
                current_type = parsed['event_type']
                
                if current_type in('EOE', 'PROCTITLE'):
                    finished_event = active_events.pop(audit_id)
                    finished_event = self.parse_in_schema_format(finished_event,audit_id)
                    self.backlog.append(finished_event)

                if (current_time - last_checked) > 1.0:
                    stale_ids = []
                    for audit_id, events in active_events.items():
                        if current_time - events['EventData']['lastSeen'] > 5.0:
                            stale_ids.append(audit_id)
                    #print(stale_ids)
                    # (code above in short and faster): stale_id = [audit_id for audit_id, event in active_events.item() if (current_time - event['lastSeen'] > 5.0)]
                    stale_events = {}
                    for stale_id in stale_ids:
                        stale_event = active_events.pop(stale_id)
                        stale_events.update(stale_event)
                        # packe in backlog (in schön format)
                    self.backlog.append(stale_events)
                    last_checked = current_time
        except Exception as e:
            print(f"Callback error: {e}")
    def parse_in_schema_format(self,event,audit_id):
            schemated_Event = {}
            
            # if it is ? it either has no ip_adress or it couldnt/shouldnt be logged
            #event['EventData']['cwd']
            schemated_Event = {
                    'event_ID'  : event['record_id'],
                    'EventTypes': [],
                    'timestamp' : event['timestamp'],
                    'process'   : getattr(event['EventData'],'pid',-1),
                    'cwd'       : getattr(event['EventData'],'cwd','./home'),
                    'exe_name'  : getattr(event['EventData'],'comm','unknown'),
                    'exe'       : event['EventData']['exe'],
                    'user_name' : event['EventData']['AUID'],
                    'isUserSudo': None,
            'out_access_addr': getattr(event,'addr',-1),
                    'addr'     : getattr(event,'laddr',-1),
                    'port'     : getattr(event,'lport',-1)
            }
            #print("parse_schema_format is used")
            schemated_Event['isUserSudo'] = False
            if event['EventData']['uid'] != '0' :
                schemated_Event['isUserSudo'] = True
            if schemated_Event['EventTypes'] == []:
                schemated_Event['EventTypes'].append(event['EventData']['type'])

            return schemated_Event

    
    def find_event_by_id(self, audit_id):
        for event in self.backlog:
            if event['record_id'] == audit_id:
                print(f"")

    def mock_event(self):
        cmd = ["sudo", "auditctl", "-m", "test1231239/11porsche"]
        subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        print("executed mock event")
    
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
    time.sleep(2)
    auditd.mock_event()
    try:
        while True:
            events = auditd.get_backlog()
            for event in events:
                print(event)
                if "test1231239/11porsche" in str(event):
                    print("found mock event!!!")
                    print('\n\n\n\n')
            print(f"new #events {len(events)}")
            time.sleep(5)
            auditd.mock_event()
    except KeyboardInterrupt:
        print("Stopping...")
        auditd.stop()
