from fastapi import APIRouter, Query
from typing import Optional
from services.alert_store import alert_store

router = APIRouter(tags=["alerts"])


@router.get("/alerts")
def get_alerts(
    severity:  Optional[str] = Query(None, description="low | medium | high | critical"),
    technique: Optional[str] = Query(None, description="MITRE ATT&CK technique, e.g. T1059.001"),
    limit:     int           = Query(200, le=1000),
):
    """Return recent alerts from alerts.json, newest last."""
    if severity:
        return alert_store.load_by_severity(severity, limit=limit)
    if technique:
        return alert_store.load_by_technique(technique, limit=limit)
    return alert_store.load_all(limit=limit)
