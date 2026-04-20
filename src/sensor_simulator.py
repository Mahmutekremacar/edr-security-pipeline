"""
Endpoint Sensor Simulator for the EDR Framework.

This script simulates a Windows endpoint sensor that continuously monitors
and sends telemetry data (network traffic and memory activity) to the
central EDR backend.

To run:
    python3 sensor_simulator.py
"""

import requests
import json
import time
import random
from datetime import datetime
import signal
import sys


class EndpointSensorSimulator:
    """
    Simulates a Windows endpoint sensor.

    Continuously generates mock telemetry data for:
    - Network traffic events
    - Memory activity events

    And sends them to the EDR backend via HTTP POST requests.
    """

    # Backend server configuration
    BACKEND_URL = "http://localhost:8000"
    LOGS_ENDPOINT = f"{BACKEND_URL}/api/logs"
    HEALTH_CHECK_ENDPOINT = f"{BACKEND_URL}/health"

    # Simulation parameters
    DEFAULT_INTERVAL = 2  # Seconds between events
    MAX_EVENTS = None  # None = infinite

    # Network simulation parameters
    COMMON_IPS = [
        "192.168.1.100",
        "192.168.1.101",
        "192.168.1.102",
        "10.0.0.1",
        "10.0.0.50",
    ]

    EXTERNAL_IPS = [
        "8.8.8.8",
        "1.1.1.1",
        "93.184.216.34",
        "142.251.32.46",
        "151.101.1.140",
    ]

    COMMON_PORTS = [80, 443, 22, 3389, 5985, 5986]
    SUSPICIOUS_PORTS = [4444, 5555, 6666, 8888, 9999, 31337]

    # Process simulation parameters
    COMMON_PROCESSES = [
        "svchost.exe",
        "explorer.exe",
        "chrome.exe",
        "firefox.exe",
        "outlook.exe",
        "word.exe",
        "excel.exe",
        "powershell.exe",
        "cmd.exe",
        "notepad.exe",
    ]

    def __init__(self, interval: int = DEFAULT_INTERVAL, max_events: int = None):
        """
        Initialize the endpoint sensor simulator.

        Args:
            interval: Seconds between events
            max_events: Maximum number of events to send (None = infinite)
        """
        self.interval = interval
        self.max_events = max_events
        self.event_count = 0
        self.anomaly_count = 0
        self.alert_count = 0
        self.running = True

        # Register signal handlers for graceful shutdown
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)

    def _signal_handler(self, signum, frame):
        """Handle shutdown signals gracefully."""
        print("\n[Sensor] Received shutdown signal. Stopping...")
        self.running = False

    def check_backend_health(self) -> bool:
        """
        Check if the backend is running and healthy.

        Returns:
            bool: True if backend is healthy, False otherwise
        """
        try:
            response = requests.get(self.HEALTH_CHECK_ENDPOINT, timeout=5)
            if response.status_code == 200:
                data = response.json()
                print(f"[Sensor] Backend is healthy")
                print(f"  - Plugins registered: {data['plugins_registered']}")
                print(f"  - Plugins enabled: {data['plugins_enabled']}")
                return True
        except requests.exceptions.RequestException as e:
            print(f"[Sensor] Backend health check failed: {str(e)}")

        return False

    def generate_network_traffic_event(self) -> dict:
        """
        Generate a mock network traffic event.

        Returns:
            dict: Network traffic event data
        """
        # Randomly decide if this should be a suspicious event
        is_suspicious = random.random() < 0.15  # 15% chance of suspicious

        if is_suspicious:
            # Generate suspicious network traffic
            source_ip = random.choice(self.COMMON_IPS)
            destination_ip = random.choice(self.EXTERNAL_IPS)
            destination_port = random.choice(self.SUSPICIOUS_PORTS)
            bytes_sent = random.randint(500000, 5000000)  # Large transfer
        else:
            # Generate normal network traffic
            source_ip = random.choice(self.COMMON_IPS)
            destination_ip = random.choice(self.EXTERNAL_IPS)
            destination_port = random.choice(self.COMMON_PORTS)
            bytes_sent = random.randint(100, 100000)

        return {
            "event_type": "network_traffic",
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "source_port": random.randint(49152, 65535),  # Ephemeral port range
            "destination_port": destination_port,
            "protocol": random.choice(["TCP", "UDP"]),
            "bytes_sent": bytes_sent,
        }

    def generate_memory_activity_event(self) -> dict:
        """
        Generate a mock memory activity event.

        Returns:
            dict: Memory activity event data
        """
        # Randomly decide if this should be a suspicious event
        is_suspicious = random.random() < 0.10  # 10% chance of suspicious

        if is_suspicious:
            # Generate suspicious memory activity
            process_name = random.choice([
                "malware.exe",
                "virus.exe",
                "trojan.exe",
                "ransomware.exe",
                "exploit.exe",
            ])
            memory_usage_mb = random.randint(1000, 2000)  # High memory usage
            memory_percentage = random.uniform(50, 100)
        else:
            # Generate normal memory activity
            process_name = random.choice(self.COMMON_PROCESSES)
            memory_usage_mb = random.randint(10, 500)
            memory_percentage = random.uniform(1, 30)

        return {
            "event_type": "memory_activity",
            "process_name": process_name,
            "process_id": random.randint(1000, 10000),
            "memory_usage_mb": round(memory_usage_mb, 2),
            "memory_percentage": round(memory_percentage, 2),
        }

    def send_event(self, event_data: dict) -> bool:
        """
        Send an event to the backend.

        Args:
            event_data: The event data to send

        Returns:
            bool: True if successful, False otherwise
        """
        try:
            response = requests.post(
                self.LOGS_ENDPOINT,
                json=event_data,
                timeout=10,
            )

            if response.status_code == 200:
                result = response.json()

                # Print event summary
                event_type = event_data.get("event_type")
                status = result.get("status")

                if status == "alert_generated":
                    self.alert_count += 1
                    alert_level = result.get("alert_level", "unknown").upper()
                    print(
                        f"[Sensor] Event #{self.event_count}: {event_type} "
                        f"-> ALERT ({alert_level})"
                    )

                    # Print detection details
                    for detection in result.get("detection_results", []):
                        print(
                            f"  - {detection['plugin_name']}: "
                            f"{detection['reason']}"
                        )
                else:
                    print(
                        f"[Sensor] Event #{self.event_count}: {event_type} "
                        f"-> OK"
                    )

                return True
            else:
                print(
                    f"[Sensor] Event #{self.event_count}: Failed "
                    f"(Status: {response.status_code})"
                )
                print(f"  Response: {response.text}")
                return False

        except requests.exceptions.RequestException as e:
            print(f"[Sensor] Event #{self.event_count}: Error - {str(e)}")
            return False

    def run(self):
        """
        Run the endpoint sensor simulator.

        Continuously generates and sends telemetry events to the backend.
        """
        print("=" * 80)
        print("EDR Framework - Endpoint Sensor Simulator")
        print("=" * 80)
        print(f"Backend URL: {self.BACKEND_URL}")
        print(f"Event interval: {self.interval} seconds")

        if self.max_events:
            print(f"Max events: {self.max_events}")
        else:
            print("Max events: Unlimited (press Ctrl+C to stop)")

        print("=" * 80)
        print()

        # Check backend health
        print("[Sensor] Checking backend health...")
        if not self.check_backend_health():
            print("[Sensor] ERROR: Backend is not responding!")
            print("[Sensor] Make sure the backend is running:")
            print("  uvicorn backend:app --host 0.0.0.0 --port 8000")
            return

        print()
        print("[Sensor] Starting to send telemetry events...")
        print()

        start_time = time.time()

        try:
            while self.running:
                self.event_count += 1

                # Check if max events reached
                if self.max_events and self.event_count > self.max_events:
                    break

                # Generate random event type
                if random.random() < 0.5:
                    event = self.generate_network_traffic_event()
                else:
                    event = self.generate_memory_activity_event()

                # Send event
                self.send_event(event)

                # Wait before sending next event
                time.sleep(self.interval)

        except KeyboardInterrupt:
            pass

        finally:
            # Print summary
            elapsed_time = time.time() - start_time
            print()
            print("=" * 80)
            print("Sensor Simulator Summary")
            print("=" * 80)
            print(f"Total events sent: {self.event_count}")
            print(f"Alerts triggered: {self.alert_count}")
            print(f"Elapsed time: {elapsed_time:.2f} seconds")
            print(f"Events per second: {self.event_count / elapsed_time:.2f}")
            print("=" * 80)


def main():
    """Main entry point."""
    import argparse

    parser = argparse.ArgumentParser(
        description="EDR Framework Endpoint Sensor Simulator"
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=2,
        help="Seconds between events (default: 2)",
    )
    parser.add_argument(
        "--max-events",
        type=int,
        default=None,
        help="Maximum number of events to send (default: unlimited)",
    )
    parser.add_argument(
        "--backend-url",
        type=str,
        default="http://localhost:8000",
        help="Backend server URL (default: http://localhost:8000)",
    )

    args = parser.parse_args()

    # Create and run simulator
    simulator = EndpointSensorSimulator(
        interval=args.interval,
        max_events=args.max_events,
    )

    if args.backend_url != "http://localhost:8000":
        simulator.BACKEND_URL = args.backend_url
        simulator.LOGS_ENDPOINT = f"{args.backend_url}/api/logs"
        simulator.HEALTH_CHECK_ENDPOINT = f"{args.backend_url}/health"

    simulator.run()


if __name__ == "__main__":
    main()
