import logging
from typing import List

from schemas.logs import PolymorphicLogEvent
from detection.factory import DetectorFactory
import detection.rules
from detection.notifications import notifications
from services.alert_store import alert_store

logger = logging.getLogger("EDR_Central")


class DummyPipeline:
    """
    Full EDR detection pipeline.
    Name kept as DummyPipeline so existing imports continue to work.
    """

    def __init__(self):
        # TungTungVirusDetector needs a notifier for its PySide6 popup
        self.notifier = notifications()
        self.detectors = DetectorFactory.create_all_detectors(notifier=self.notifier)

    def process_batch(self, messages: List[PolymorphicLogEvent], source=None) -> dict:
        alerts_triggered = 0
        event_counts = {}

        for msg in messages:
            event_counts[msg.event_type] = event_counts.get(msg.event_type, 0) + 1

            for detector in self.detectors:
                alert = detector.analyze(msg)
                if alert:
                    logger.warning(f"🚨 Source: {source} - {alert}")
                    print(f"🚨 ALERT DETECTED: {alert}")
                    alerts_triggered += 1

                    # Persist to alerts.json
                    alert_store.save(
                        source=source or "unknown",
                        detector_name=detector.name,
                        severity=detector.severity,
                        mitre_technique_id=getattr(detector, "mitre_technique_id", ""),
                        mitre_tactic=getattr(detector, "mitre_tactic", ""),
                        message=alert,
                    )

        return {
            "status": "processed",
            "message_count": len(messages),
            "alerts_triggered": alerts_triggered,
            "event_type_counts": event_counts,
            "source": source,
        }
