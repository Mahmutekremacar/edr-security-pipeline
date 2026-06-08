import logging
from typing import List
from schemas.logs import PolymorphicLogEvent
from detection.rules import DummyAnomalyDetector, NetworkTrafficDetector

logger = logging.getLogger("EDR_Central")


class DummyPipeline:
    def __init__(self):
        self.detectors = [
            DummyAnomalyDetector(),
            NetworkTrafficDetector(),
        ]

    def process_batch(self, messages: List[PolymorphicLogEvent], source=None) -> dict:
        alert_details = []
        event_counts = {}

        for idx, msg in enumerate(messages):
            event_counts[msg.event_type] = event_counts.get(msg.event_type, 0) + 1
            for detector in self.detectors:
                hit = detector.analyze(msg)
                if hit:
                    hit["event_index"] = idx   # links alert back to its event row
                    alert_details.append(hit)
                    logger.warning("🚨 Source: %s — [%s] %s", source, hit["severity"].upper(), hit["message"])
                    print(f"🚨 ALERT [{hit['severity'].upper()}] {hit['message']}")

        return {
            "status": "processed",
            "message_count": len(messages),
            "alerts_triggered": len(alert_details),
            "event_type_counts": event_counts,
            "source": source,
            "alert_details": alert_details,   # consumed by IngestionService, not exposed to API
        }
