# engine.py
import time
import json
import threading
import queue
from jsonschema import Draft7Validator
import yaml

from mapper import extract_raw_data, map_to_schema, get_os

def load_config(config_path="config.yaml"): 
    try:
        with open(config_path, 'r') as file:
            return yaml.safe_load(file)
    except FileNotFoundError:
        print(f"Kritischer Fehler: Config-Datei '{config_path}' nicht gefunden!")
        exit(1)
        
class AuditEngine:
    def __init__(self, config_path="config.yaml"):
        self.config = load_config(config_path)
        
        # Schema und Validator
        with open(self.config['paths']['schema_file'], 'r') as f:
            audit_schema = json.load(f)
        self.validator = Draft7Validator(audit_schema)
        self.os_tag = get_os()
        
        # Thread-Steuerung und queue
        self.event_queue = queue.Queue()
        self.stop_event = threading.Event()
        self.pause_event = threading.Event() 
        
        #(Der Backlog für den Client)
        self.processed_events = []
        self.buffer_lock = threading.Lock()
        
        # Metriken für die Statusabfrage
        self.metrics = {
            "total_received": 0,
            "total_validated": 0,
            "total_rejected": 0,
            "start_time": None
        }
        
        self.reader_thread = None
        self.processor_thread = None

    # --- STEUERUNGS-FUNKTIONEN FÜR DEN CLIENT ---

    def start(self):
        """Startet die gesamte Pipeline im Hintergrund."""
        if self.reader_thread and self.reader_thread.is_alive():
            return "Pipeline läuft bereits."
            
        self.stop_event.clear()
        self.pause_event.clear()
        self.metrics["start_time"] = time.time()
        
        self.reader_thread = threading.Thread(
            target=self._log_reader, 
            args=(self.config['paths']['input_log'],),
            daemon=True
        )
        self.processor_thread = threading.Thread(
            target=self._event_processor,
            daemon=True
        )
        
        self.reader_thread.start()
        self.processor_thread.start()
        return "Pipeline erfolgreich gestartet."

    def stop(self):
        """Stoppt die Pipeline sauber."""
        self.stop_event.set()
        if self.processor_thread:
            self.processor_thread.join(timeout=3.0)
        # reader_thread ?
        return "Pipeline gestoppt."

    def pause(self):
        """Pausiert die Verarbeitung von Events temporär."""
        self.pause_event.set()
        return "Pipeline pausiert."

    def resume(self):
        """Setzt die Verarbeitung fort."""
        self.pause_event.clear()
        return "Pipeline fortgesetzt."

    def get_status(self):
        """Liefert Live-Statistiken an den Client."""
        uptime = 0
        if self.metrics["start_time"]:
            uptime = round(time.time() - self.metrics["start_time"], 2)
            
        return {
            "is_running": self.reader_thread.is_alive() if self.reader_thread else False,
            "is_paused": self.pause_event.is_set(),
            "queue_backlog_size": self.event_queue.qsize(),
            "buffer_unread_events": len(self.processed_events),
            "uptime_seconds": uptime,
            "metrics": self.metrics
        }

    def get_new_events(self):
        """Holt alle seit dem letzten Mal validierten Events ab und leert den Puffer."""
        with self.buffer_lock:
            extracted = list(self.processed_events)
            self.processed_events.clear()
        return extracted

    # --- INTERNE ARBEITER (THREADS) ---

    def _log_reader(self, filepath):
        try:


            with open(filepath, 'r') as infile:
                while not self.stop_event.is_set():
                    
                    line = infile.readline()
                    if not line:
                        time.sleep(0.1)
                        continue
                    
                   
                    while self.pause_event.is_set() and not self.stop_event.is_set():
                        time.sleep(0.2)
                        
                    if line.strip():
                        self.event_queue.put(line)
                        self.metrics["total_received"] += 1
        except Exception as e:
            print(f"[Engine Error] Reader abgestürzt: {e}")

    def _event_processor(self):
        while not self.stop_event.is_set() or not self.event_queue.empty():
            try:
                #print("event_processor_test")
                line = self.event_queue.get(timeout=1.0)
                
                raw_data = extract_raw_data(line)
                if not raw_data:
                    self.event_queue.task_done()
                    continue
                
                schema_data = map_to_schema(raw_data, self.os_tag)
                
                if schema_data:
                    is_valid = False
                    if self.config['settings']['strict_validation']:
                        if self.validator.is_valid(schema_data):
                            is_valid = True
                        else:
                            self.metrics["total_rejected"] += 1
                    else:
                        is_valid = True

                    if is_valid:
                        self.metrics["total_validated"] += 1
                        # Thread-sicher in den Client-Puffer schieben
                        with self.buffer_lock:
                            self.processed_events.append(schema_data)
                
                self.event_queue.task_done()
            except queue.Empty:
                continue

if __name__ == "__main__":
    audit = AuditEngine()

    AuditEngine.start(audit)
    
    while True:    
        print(AuditEngine.get_status(audit))
        print(AuditEngine.get_new_events(audit))
        
