import win32evtlog
import xml.etree.ElementTree as ET

class EventCollector:
    def __init__(self):
        """
        Initializes the collector and tracks the last processed record ID.
        """
        self.log_path = 'Microsoft-Windows-Sysmon/Operational'
        self.ns = {'ns': 'http://schemas.microsoft.com/win/2004/08/events/event'}
        self.last_record_id = None 

    def get_recent_events(self, max_events=50):
        """
        Queries the Windows Event Log and extracts only new events.
        based on the last seen RecordId.
        """
        extracted_data = []
        try:
            # 257 = EvtQueryChannelPath | EvtQueryReverseDirection (Newest first)
            query_handle = win32evtlog.EvtQuery(self.log_path, 257)
            events = win32evtlog.EvtNext(query_handle, max_events)
            
            batch_data = []

            if events:
                for event in events:
                    xml_content = win32evtlog.EvtRender(event, win32evtlog.EvtRenderEventXml)
                    root = ET.fromstring(xml_content)
                    
                    system_node = root.find('.//ns:System', self.ns)
                    current_record_id = int(system_node.find('ns:EventRecordID', self.ns).text)

                    # Stop if we hit an event we've already processed
                    if self.last_record_id is not None and current_record_id <= self.last_record_id:
                        break

                    event_id = root.find('.//ns:EventID', self.ns).text
                    time_created_el = root.find('.//ns:TimeCreated', self.ns)
                    timestamp = time_created_el.get('SystemTime') if time_created_el is not None else "Unknown"
                    
                    data_points = {}
                    for data in root.findall('.//ns:Data', self.ns):
                        name = data.get('Name')
                        data_points[name if name else "Detail"] = data.text
                    
                    batch_data.append({
                        "record_id": current_record_id,
                        "event_id": str(event_id),
                        "timestamp": str(timestamp),
                        "details": data_points
                    })

            # Check if we actually found new events
            if batch_data:
                # Find the maximum RecordID in the current batch to ensure we never miss one
                current_max_id = max(item["record_id"] for item in batch_data)
                
                # Update the state with the highest ID found
                self.last_record_id = current_max_id
                
                # Reverse to maintain chronological order (oldest to newest) for the backend
                extracted_data = batch_data[::-1]
                
                print(f"Collected {len(extracted_data)} new events. Last RecordID: {self.last_record_id}")
            else:
                current_id_display = self.last_record_id if self.last_record_id is not None else "None"
                print(f"Collected 0 new events. Last RecordID: {current_id_display}")
            
        except Exception as e:
            print(f"Collector Error: {e}")
            
        return extracted_data