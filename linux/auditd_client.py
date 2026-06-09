import argparse
import os
import socket
import time
from typing import Any

import requests

from auditd_output import Auditd


BACKEND_IP = os.getenv("AUDITD_BACKEND_IP", "192.168.100.53")
DEFAULT_SERVER_URL = os.getenv(
    "AUDITD_SERVER_URL", f"http://{BACKEND_IP}:8000/api/ingest/json/{{client_id}}"
)
DEFAULT_INTERVAL = float(os.getenv("AUDITD_PUSH_INTERVAL", "2.0"))
DEFAULT_BATCH_SIZE = int(os.getenv("AUDITD_BATCH_SIZE", "50"))
DEFAULT_TIMEOUT = float(os.getenv("AUDITD_HTTP_TIMEOUT", "3.0"))


class AuditdClient:
    def __init__(
        self,
        server_url: str = DEFAULT_SERVER_URL,
        client_id: str | None = None,
        source: str = "linux-auditd",
        interval: float = DEFAULT_INTERVAL,
        batch_size: int = DEFAULT_BATCH_SIZE,
        timeout: float = DEFAULT_TIMEOUT,
    ):
        self.auditd = Auditd()
        self.server_url = server_url
        self.client_id = client_id or socket.gethostname()
        self.source = source
        self.interval = interval
        self.batch_size = batch_size
        self.timeout = timeout
        self.pending_events: list[dict[str, Any]] = []

    def _resolve_server_url(self) -> str:
        if "{client_id}" in self.server_url:
            return self.server_url.format(client_id=self.client_id)
        return self.server_url.rstrip("/")

    def _pull_new_events(self) -> None:
        new_events = self.auditd.get_backlog()
        if new_events:
            self.pending_events.extend(new_events)

    def _collect_batch(self) -> list[dict[str, Any]]:
        if not self.pending_events:
            return []

        if self.batch_size <= 0:
            batch = list(self.pending_events)
            self.pending_events.clear()
            return batch

        batch = self.pending_events[: self.batch_size]
        self.pending_events = self.pending_events[self.batch_size :]
        return batch

    def _send_batch(self, events: list[dict[str, Any]]) -> bool:
        if not events:
            return True

        payload = {
            # Auditd-Dictionaries bleiben unverändert und werden 1:1 weitergereicht.
            "source": self.source,
            "messages": events,
        }

        try:
            response = requests.post(
                self._resolve_server_url(),
                json=payload,
                timeout=self.timeout,
            )
            if response.ok:
                print(f"[+] Sent {len(events)} audit events to {self._resolve_server_url()} ({response.status_code})")
                return True

            print(f"[-] Server rejected batch ({response.status_code}): {response.text}")
            return False
        except requests.exceptions.RequestException as exc:
            print(f"[!] Could not send audit events: {exc}")
            return False

    def run(self) -> None:
        print(f"[*] Starting auditd client for {self.client_id}")
        print(f"[*] Target: {self._resolve_server_url()}")
        self.auditd.scanner()

        try:
            while True:
                self._pull_new_events()
                batch = self._collect_batch()
                if batch:
                    if not self._send_batch(batch):
                        self.pending_events = batch + self.pending_events
                        time.sleep(self.interval)
                    continue

                time.sleep(self.interval)
        except KeyboardInterrupt:
            print("Stopping auditd client...")
        finally:
            self.auditd.stop()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Forward auditd events from auditd_output.py to an HTTP server."
    )
    parser.add_argument(
        "--backend-ip",
        default=BACKEND_IP,
        help="Placeholder IP used to build the default server URL.",
    )
    parser.add_argument(
        "--server-url",
        default=DEFAULT_SERVER_URL,
        help="Target endpoint. Supports {client_id} placeholders.",
    )
    parser.add_argument(
        "--client-id",
        default=None,
        help="Client identifier used in the request URL.",
    )
    parser.add_argument(
        "--source",
        default="linux-auditd",
        help="Source name stored in the request body.",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=DEFAULT_INTERVAL,
        help="Seconds to wait between empty backlog checks.",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=DEFAULT_BATCH_SIZE,
        help="Maximum number of events to send per request.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help="HTTP timeout in seconds.",
    )
    return parser


def main() -> None:
    args = build_parser().parse_args()
    server_url = args.server_url
    if server_url == DEFAULT_SERVER_URL and args.backend_ip != BACKEND_IP:
        server_url = f"http://{args.backend_ip}:8000/api/ingest/json/{{client_id}}"

    client = AuditdClient(
        server_url=server_url,
        client_id=args.client_id,
        source=args.source,
        interval=args.interval,
        batch_size=args.batch_size,
        timeout=args.timeout,
    )
    client.run()


if __name__ == "__main__":
    main()