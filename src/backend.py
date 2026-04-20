# The Central Backend


from fastapi import FastAPI
import logging
from shared import LogEvent, DummyAnomalyDetector

# Setup basic console logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger("EDR_Central")

app = FastAPI(title="EDR Central Backend MVP")

# Initialize our plugins (In the future, this could dynamically load all classes in a /plugins folder)
detectors = [DummyAnomalyDetector()]


@app.post("/api/logs")
async def process_telemetry(event: LogEvent):
    """
    Endpoint to receive JSON telemetry.
    Data Input -> Pydantic Validation -> Analysis -> Output
    """
    alert_triggered = False

    # Pass the validated event through all active plugins
    for detector in detectors:
        alert = detector.analyze(event)

        if alert:
            # Output / Logging (Trigger!)
            logger.warning(f"🚨 ALERT DETECTED: {alert}")
            alert_triggered = True

    if not alert_triggered:
        logger.info(f"✅ Normal event logged: {event.event_type}")

    return {"status": "success", "alert_triggered": alert_triggered}

# Run with: uvicorn backend:app --reload