# mapper.py
import json
import re
from datetime import datetime, timezone
import platform
import yaml
import time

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
        "type": raw_event["key"],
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