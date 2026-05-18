import json
import re
from datetime import datetime, timezone
from jsonschema import Draft7Validator,exceptions
import platform
import yaml

# =============================================================================
# MODUL 1: EXTRACT (Parser)
# =============================================================================
def extract_raw_data(line):
    """
    Nimmt eine Zeile aus audit.log und wandelt sie in ein rohes Dictionary um.
    Verändert keine Daten, wendet kein Schema an.
    """
    raw_event = {}
    
    # 1. Event-ID und Epoche aus dem msg=audit(123:45) String extrahieren
    msg_match = re.search(r'msg=audit\(([\d\.]+:\d+)\)', line)
    if msg_match:
        raw_event["raw_event_id"] = msg_match.group(1)
        raw_event["raw_epoch"] = raw_event["raw_event_id"].split(':')[0]

    
    # 2. Alle restlichen key=value Paare (inklusive "key=..." und "res=...") finden
    # Dieser Regex findet alles im Format schlüssel=wert oder schlüssel="wert"
    kv_pattern = re.compile(r'([^\s=]+)=([^\s=]+|"[^"]*")')
    matches = kv_pattern.findall(line)
    
    for key, value in matches:
        raw_event[key] = value.strip('"')
        
    return raw_event

def get_os():
    return platform.system() + " " + platform.release()

# =============================================================================
# MODUL 2: TRANSFORM (Mapper)
# =============================================================================
def map_to_schema(raw_event, os_tag):
    """
    Nimmt das rohe Dictionary und formatiert/filtert es strikt nach unserem
    flachen JSON-Schema (Datenvertrag). Gibt 'None' zurück, wenn Daten fehlen.
    """
    # Wenn es kein richtiges Audit-Event ist, direkt verwerfen
    if "raw_event_id" not in raw_event or "key" not in raw_event:
        return None
        
    # Wenn es nur Systemrauschen ohne unseren OS_path_tag ist, verwerfen
    if raw_event["key"] == "(null)":
        return None

    # --- PFLICHTFELDER BAUEN ---
    schema_event = {
        "event_id": raw_event["raw_event_id"],
        "category": raw_event["key"],
        "OS_tag": os_tag
    }
    
    # Timestamp konvertieren
    try:
        schema_event["timestamp"] = datetime.fromtimestamp(
            float(raw_event["raw_epoch"]), tz=timezone.utc
        ).isoformat()
    except (ValueError, KeyError):
        return None # Ohne validen Timestamp blockiert unsere Pipeline

    # --- OPTIONALE FELDER BAUEN ---
    
    # User ID (auid) mappen
    #  "4294967295" is the value to prevent an integer overflow
    # if the value is used it means the 32-bit unsigned integer was used and the actual auid is unknown
    if "auid" in raw_event and raw_event["auid"] != "4294967295":
        try:
            schema_event["user_id"] = int(raw_event["auid"])
        except ValueError:
            pass
            
    # Action Successful (res) mappen
    if "res" in raw_event:
        res_val = raw_event["res"].lower()
        schema_event["action_successful"] = True if res_val in ['success', 'yes', '1'] else False

    return schema_event



# =============================================================================
# MODUL 3: LOAD & VALIDATE (Pipeline)
# =============================================================================
def load_config(config_path="config.yaml"):
    """Lädt die Einstellungen aus der YAML-Datei."""
    try:
        with open(config_path, 'r') as file:
            return yaml.safe_load(file)
    except FileNotFoundError:
        print(f"Kritischer Fehler: Config-Datei '{config_path}' nicht gefunden!")
        exit(1)

def run_pipeline(config_path="config.yaml"):
    config = load_config(config_path)
    
    # 1. JSON Schema laden
    try:
        with open(config['paths']['schema_file'], 'r') as f:
            audit_schema = json.load(f)
    except FileNotFoundError:
        print(f"Fehler: Schema '{config['paths']['schema_file']}' nicht gefunden!")
        exit(1)

    # 2. NEU: Validator VOR der Schleife kompilieren (Verhindert das Einfrieren!)
    # Dies checkt das Schema genau 1x beim Start ab.
    validator = Draft7Validator(audit_schema)

    final_events = []
    debug_raw_events = [] 
    current_os_tag = get_os()
    
    print(f"Starte Pipeline für OS: {current_os_tag}")
    print("Draft-07 Schema-Validierung ist AKTIV.")

    try:
        with open(config['paths']['input_log'], 'r') as infile:
            for line in infile:
                if not line.strip():
                    continue
                
                raw_data = extract_raw_data(line)
                if raw_data:
                    debug_raw_events.append(raw_data)
                
                schema_data = map_to_schema(raw_data, current_os_tag)
                
                # 3. NEU: Performante Validierung
                if schema_data:
                    if config['settings']['strict_validation']:
                        if validator.is_valid(schema_data):
                            final_events.append(schema_data)
                        else:
                            # Gibt nur den ersten gefundenen Fehler aus, um Logs sauber zu halten
                            errors = sorted(validator.iter_errors(schema_data), key=lambda e: e.path)
                            if errors:
                                print(f"Validierungsfehler bei Event {schema_data.get('event_id', 'UNKNOWN')}: {errors[0].message}")
                    else:
                        final_events.append(schema_data)

        # Output schreiben
        with open(config['paths']['output_json'], 'w') as outfile:
            json.dump(final_events, outfile, indent=4)
            
        with open(config['paths']['debug_raw'], 'w') as dbg_file:
            json.dump(debug_raw_events, dbg_file, indent=4)
            
        print(f"Erfolg! {len(final_events)} Schema-konforme Events gespeichert.")

    except PermissionError:
        print(f"Fehler: Root-Rechte (sudo) fehlen für {config['paths']['input_log']}!")
    except Exception as e:
        print(f"Unerwarteter Fehler: {e}")


if __name__ == "__main__":
    # Die Pipeline braucht jetzt nur noch den Pfad zur Config!
    run_pipeline("config.yaml")