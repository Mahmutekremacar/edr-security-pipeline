import win32evtlog
import xml.etree.ElementTree as ET
import threading
import platform
from schemas import UnifiedEventSchema

def parse_event_xml(xml_content):
    ns = {'ns': 'http://schemas.microsoft.com/win/2004/08/events/event'}
    root = ET.fromstring(xml_content)

    system_node = root.find('ns:System', ns)
    event_data_node = root.find('ns:EventData', ns)

    data_points = {}
    if event_data_node is not None:
        for data in event_data_node.findall('ns:Data', ns):
            name = data.get('Name') or 'Detail'
            data_points[name] = data.text if data.text is not None else ""

    event_id, record_id, timestamp = None, None, None

    if system_node is not None:
        id_node = system_node.find('ns:EventID', ns)
        rec_node = system_node.find('ns:EventRecordID', ns)
        time_node = system_node.find('ns:TimeCreated', ns)

        if id_node is not None:
            event_id = id_node.text
        if rec_node is not None:
            record_id = int(rec_node.text) if rec_node.text else None
        if time_node is not None:
            timestamp = time_node.get('SystemTime')

    return {
        'event_id': event_id,
        'record_id': record_id,
        'timestamp': timestamp,
        'EventData': data_points,
    }


class EventScanner:
    def __init__(self):
        self.ns = {'ns': 'http://schemas.microsoft.com/win/2004/08/events/event'}
        # Only keeping sysmon active for initial schema testing
        self.log_path = {
            'sysmon': 'Microsoft-Windows-Sysmon/Operational', 
            # 'Windows Defender': 'Microsoft-Windows-Windows Defender/Operational', 
            # 'PowerShell-Operational': 'Microsoft-Windows-PowerShell/Operational',
            # 'TaskScheduler': 'Microsoft-Windows-TaskScheduler/Operational', 
            # 'Firewall With Advanced Security': 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall',
            # 'TerminalServices-LocalSessionManager': 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational', 
            # 'DriverFrameworks-UserMode': 'Microsoft-Windows-DriverFrameworks-UserMode/Operational',
            # 'DNS-Client': 'Microsoft-Windows-DNS-Client/Operational', 
            # 'WindowsUpdateClient': 'Microsoft-Windows-WindowsUpdateClient/Operational'
        }
        self.subscriptions = []
        self.backlog = []
        self.lock = threading.Lock()
        self.os_type = f"{platform.system()} {platform.release()}"

    def scanner(self):
        for event_type, path in self.log_path.items():
            try:
                subscription = win32evtlog.EvtSubscribe(
                    ChannelPath=path,
                    Flags=win32evtlog.EvtSubscribeToFutureEvents,
                    Query="*",
                    Callback=self.win_evt_callback,
                    Context=event_type
                )
                self.subscriptions.append(subscription)
                print(f"[+] Subscription active for: {event_type}")
            except Exception as e:
                print(f"[-] Subscription failed for {event_type}: {e}")

    def win_evt_callback(self, action, context, event):
        if action == win32evtlog.EvtSubscribeActionDeliver:
            try:
                xml = win32evtlog.EvtRender(event, win32evtlog.EvtRenderEventXml)
                parsed = parse_event_xml(xml)
                
                raw_output = {
                    "event_type": str(context),
                    "record_id": parsed.get('record_id'),
                    "event_id": str(parsed.get('event_id')),
                    "timestamp": str(parsed.get('timestamp')),
                    "EventData": parsed.get('EventData')
                }

                # Strict validation via Pydantic (sysmon only)
                if raw_output["event_type"] == "sysmon":
                    validated_schema = UnifiedEventSchema(**raw_output)
                    output = validated_schema.model_dump()
                else:
                    output = raw_output
                
                output["os_type"] = self.os_type

                with self.lock:
                    self.backlog.append(output)

            except Exception as e:
                # Prevent thread from dying on validation/parsing errors
                print(f"[-] Callback processing error: {e}")
                
        elif action == win32evtlog.EvtSubscribeActionError:
            print("[-] Windows subscription error.")

    def get_backlog(self):
        with self.lock:
            extracted_data = list(self.backlog)
            self.backlog.clear()
        return extracted_data