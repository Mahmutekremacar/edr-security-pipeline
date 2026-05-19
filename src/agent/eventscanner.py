import win32evtlog
import xml.etree.ElementTree as ET
import time
import threading
import platform
import requests


def parse_event_xml(xml_content):

    ns = {
        'ns': 'http://schemas.microsoft.com/win/2004/08/events/event'
    }

    root = ET.fromstring(xml_content)

    system_node = root.find('ns:System', ns)
    event_data_node = root.find('ns:EventData', ns)

    data_points = {}

    if event_data_node is not None:

        for data in event_data_node.findall('ns:Data', ns):

            name = data.get('Name') or 'Detail'

            data_points[name] = data.text

    return {

        'event_id':
            system_node.find(
                'ns:EventID',
                ns
            ).text
            if system_node is not None and
               system_node.find('ns:EventID', ns) is not None
            else None,

        'record_id':
            int(
                system_node.find(
                    'ns:EventRecordID',
                    ns
                ).text
            )
            if system_node is not None and
               system_node.find(
                   'ns:EventRecordID',
                   ns
               ) is not None
            else None,

        'timestamp':
            system_node.find(
                'ns:TimeCreated',
                ns
            ).get('SystemTime')
            if system_node is not None and
               system_node.find(
                   'ns:TimeCreated',
                   ns
               ) is not None
            else None,

        'EventData': data_points,
    }


class EventScanner:

    def __init__(self):

        self.ns = {
            'ns':
                'http://schemas.microsoft.com/win/2004/08/events/event'
        }

        self.log_path = {

            'sysmon':
                'Microsoft-Windows-Sysmon/Operational',

            'Windows Defender':
                'Microsoft-Windows-Windows Defender/Operational',

            'PowerShell':
                'Microsoft-Windows-PowerShell/Operational',

            'TaskScheduler':
                'Microsoft-Windows-TaskScheduler/Operational',

            'Firewall With Advanced Security':
                'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall',

            'TerminalServices-LocalSessionManager':
                'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',

            'DriverFrameworks-UserMode':
                'Microsoft-Windows-DriverFrameworks-UserMode/Operational',

            'DNS-Client':
                'Microsoft-Windows-DNS-Client/Operational',

            'WindowsUpdateClient':
                'Microsoft-Windows-WindowsUpdateClient/Operational'
        }

        self.subscriptions = []

        self.backlog = []

        self.lock = threading.Lock()

        self.os_type = (
                platform.system()
                + " "
                + platform.release()
        )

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

                print(f"Listening on: {event_type}")

            except Exception as e:

                print(
                    f"Couldn't start event subscription for "
                    f"{event_type} Error: {e}"
                )

    def win_evt_callback(self, action, context, event):

        if action == win32evtlog.EvtSubscribeActionDeliver:

            xml = win32evtlog.EvtRender(
                event,
                win32evtlog.EvtRenderEventXml
            )

            parsed = parse_event_xml(xml)

            output = {

                "event_type": str(context),

                "record_id": parsed.get('record_id'),

                "event_id": str(parsed.get('event_id')),

                "timestamp": str(parsed.get('timestamp')),

                "EventData": parsed.get('EventData')
            }

            with self.lock:

                self.backlog.append(output)

                print("New event added to backlog")

        elif action == win32evtlog.EvtSubscribeActionError:

            print("Callback Error")

    def get_backlog(self):

        with self.lock:

            extracted_data = list(self.backlog)

            self.backlog.clear()

        return extracted_data

    def send_to_server(self):

        events = self.get_backlog()

        if not events:

            print("No new events")

            return

        payload = {

            "source": "windows-client",

            "messages": events
        }

        try:

            response = requests.post(

                "http://127.0.0.1:8000/api/ingest/json/windows-client",

                json=payload
            )

            print(
                "Server response:",
                response.status_code
            )

            print(response.text)

        except Exception as e:

            print("Error sending events:", e)


scanner = EventScanner()

scanner.scanner()

while True:

    scanner.send_to_server()

    time.sleep(10)