"""
Central EDR Backend Server (FastAPI).

This module implements the central EDR server that receives telemetry data
from endpoints, validates it, runs it through detection plugins, and
generates alerts for anomalies.

To run:
    uvicorn backend:app --host 0.0.0.0 --port 8000 --reload
"""

from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from typing import Union, List
import json
import uuid
from datetime import datetime
from contextlib import asynccontextmanager

from models import (
    NetworkTrafficEvent,
    MemoryActivityEvent,
    DetectionResult,
    AlertData,
)
from plugins.plugin_manager import PluginManager
from plugins.statistical_anomaly_detector import StatisticalAnomalyDetector

# Global plugin manager instance
plugin_manager = PluginManager()

# Alert storage (in-memory for Sprint 1; can be replaced with a database)
alerts_storage: List[AlertData] = []

# Event statistics
event_stats = {
    "total_events": 0,
    "network_events": 0,
    "memory_events": 0,
    "anomalies_detected": 0,
    "alerts_triggered": 0,
}


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Lifespan context manager for FastAPI application.

    Initializes plugins on startup and performs cleanup on shutdown.
    """
    # Startup
    print("[Backend] Initializing EDR Backend...")

    # Register detection plugins
    statistical_detector = StatisticalAnomalyDetector()
    plugin_manager.register_plugin(statistical_detector)

    print(f"[Backend] Registered {plugin_manager.get_plugin_count()} plugin(s)")
    print(f"[Backend] EDR Backend is ready to receive telemetry data")

    yield

    # Shutdown
    print("[Backend] Shutting down EDR Backend...")
    print(f"[Backend] Total events processed: {event_stats['total_events']}")
    print(f"[Backend] Anomalies detected: {event_stats['anomalies_detected']}")
    print(f"[Backend] Alerts triggered: {event_stats['alerts_triggered']}")


# Create FastAPI application
app = FastAPI(
    title="EDR Framework Backend",
    description="Extensible Endpoint Detection and Response Framework",
    version="1.0.0",
    lifespan=lifespan,
)


@app.get("/health")
async def health_check():
    """
    Health check endpoint.

    Returns:
        dict: Health status and basic statistics
    """
    return {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat(),
        "plugins_registered": plugin_manager.get_plugin_count(),
        "plugins_enabled": plugin_manager.get_enabled_plugin_count(),
        "total_events": event_stats["total_events"],
        "anomalies_detected": event_stats["anomalies_detected"],
        "alerts_triggered": event_stats["alerts_triggered"],
    }


@app.get("/plugins")
async def get_plugins():
    """
    Get information about registered plugins.

    Returns:
        dict: List of plugins and their metadata
    """
    return {
        "total_plugins": plugin_manager.get_plugin_count(),
        "enabled_plugins": plugin_manager.get_enabled_plugin_count(),
        "plugins": plugin_manager.get_plugin_info(),
    }


@app.post("/api/logs")
async def receive_logs(
        event_data: dict,
        background_tasks: BackgroundTasks,
):
    """
    Receive and process telemetry data from endpoints.

    This endpoint accepts JSON telemetry data, validates it, runs it through
    detection plugins, and generates alerts if anomalies are detected.

    Args:
        event_data: The telemetry event data (must include 'event_type')
        background_tasks: FastAPI background tasks for async processing

    Returns:
        dict: Processing result and any alerts generated

    Raises:
        HTTPException: If the event data is invalid
    """
    try:
        event_stats["total_events"] += 1

        # Determine event type and validate
        event_type = event_data.get("event_type")

        if event_type == "network_traffic":
            event = NetworkTrafficEvent(**event_data)
            event_stats["network_events"] += 1
        elif event_type == "memory_activity":
            event = MemoryActivityEvent(**event_data)
            event_stats["memory_events"] += 1
        else:
            raise ValueError(f"Unknown event type: {event_type}")

        # Run event through detection plugins
        detection_results = plugin_manager.analyze(event)

        # Check if any anomalies were detected
        anomalies = [r for r in detection_results if r.is_anomalous]

        if anomalies:
            event_stats["anomalies_detected"] += len(anomalies)

            # Generate alert
            alert = AlertData(
                alert_id=str(uuid.uuid4()),
                event_data=event_data,
                detection_results=anomalies,
                alert_level=max(
                    (r.severity for r in anomalies),
                    key=lambda x: ["low", "medium", "high", "critical"].index(x),
                ),
                timestamp=datetime.utcnow(),
            )

            event_stats["alerts_triggered"] += 1
            alerts_storage.append(alert)

            # Schedule alert processing (e.g., Windows Alert)
            background_tasks.add_task(process_alert, alert)

            return {
                "status": "alert_generated",
                "event_id": str(uuid.uuid4()),
                "alert_id": alert.alert_id,
                "alert_level": alert.alert_level,
                "detection_results": [r.dict() for r in anomalies],
                "timestamp": datetime.utcnow().isoformat(),
            }

        return {
            "status": "processed",
            "event_id": str(uuid.uuid4()),
            "event_type": event_type,
            "anomalies_detected": False,
            "timestamp": datetime.utcnow().isoformat(),
        }

    except ValidationError as e:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid event data: {str(e)}",
        )
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error processing event: {str(e)}",
        )


@app.get("/alerts")
async def get_alerts(limit: int = 100):
    """
    Retrieve stored alerts.

    Args:
        limit: Maximum number of alerts to return

    Returns:
        dict: List of alerts
    """
    return {
        "total_alerts": len(alerts_storage),
        "alerts": [a.dict() for a in alerts_storage[-limit:]],
    }


@app.get("/alerts/{alert_id}")
async def get_alert(alert_id: str):
    """
    Retrieve a specific alert by ID.

    Args:
        alert_id: The alert ID

    Returns:
        dict: The alert details

    Raises:
        HTTPException: If the alert is not found
    """
    for alert in alerts_storage:
        if alert.alert_id == alert_id:
            return alert.dict()

    raise HTTPException(status_code=404, detail="Alert not found")


@app.get("/stats")
async def get_statistics():
    """
    Get event processing statistics.

    Returns:
        dict: Current statistics
    """
    return {
        "total_events": event_stats["total_events"],
        "network_events": event_stats["network_events"],
        "memory_events": event_stats["memory_events"],
        "anomalies_detected": event_stats["anomalies_detected"],
        "alerts_triggered": event_stats["alerts_triggered"],
        "timestamp": datetime.utcnow().isoformat(),
    }


async def process_alert(alert: AlertData):
    """
    Process an alert (background task).

    In a real implementation, this would trigger Windows Alerts,
    send notifications, or perform other actions.

    Args:
        alert: The alert to process
    """
    print(f"\n{'=' * 80}")
    print(f"[ALERT] Alert ID: {alert.alert_id}")
    print(f"[ALERT] Level: {alert.alert_level.upper()}")
    print(f"[ALERT] Timestamp: {alert.timestamp}")
    print(f"[ALERT] Event Type: {alert.event_data.get('event_type')}")
    print(f"[ALERT] Detections:")

    for result in alert.detection_results:
        print(f"  - Plugin: {result.plugin_name}")
        print(f"    Severity: {result.severity}")
        print(f"    Confidence: {result.confidence:.2%}")
        print(f"    Reason: {result.reason}")

    print(f"{'=' * 80}\n")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8000,
        log_level="info",
    )