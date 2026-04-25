
from fastapi import FastAPI
from api.router import api_router
import logging
from detection.rules import PolymorphicLogEvent, DummyAnomalyDetector

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
logger = logging.getLogger("EDR_Central")

app = FastAPI(title="EDR `Pipeline`")
app.include_router(api_router)

detectors = [DummyAnomalyDetector()]


@app.post("/api/logs")
async def process_telemetry(event: PolymorphicLogEvent):
    """
    Endpoint to receive JSON telemetry.
    Data Input -> Pydantic Validation -> Analysis -> Output
    """
    alert_triggered = False


    for detector in detectors:
        alert = detector.analyze(event)

        if alert:

            logger.warning(f"🚨 ALERT DETECTED: {alert}")
            alert_triggered = True

    if not alert_triggered:
        logger.info(f"✅ Normal event logged: {event.event_type}")

    return {"status": "success", "alert_triggered": alert_triggered}

# Run with: uvicorn backend:app --reload