import time
import requests

from eventscanner import EventScanner


class TelemetryClient:

    def __init__(self):

        self.server_url = (
            "http://127.0.0.1:8000"
        )

        self.client_id = (
            "windows-client1"
        )

        self.scanner = EventScanner()

    def send_events(self):

        events = self.scanner.get_backlog()

        if not events:

            print("No new events")

            return

        payload = {

            "source": self.client_id,

            "messages": events
        }

        try:

            response = requests.post(

                f"{self.server_url}/api/ingest/json/{self.client_id}",

                json=payload
            )

            print(
                "Server response:",
                response.status_code
            )

            print(response.text)

        except Exception as e:

            print(
                "Error sending events:",
                e
            )

    def run(self):

        self.scanner.scanner()

        while True:

            self.send_events()

            time.sleep(10)


client = TelemetryClient()

client.run()