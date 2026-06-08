"""
Historical query endpoints.

All routes are read-only — they hit the SQLite store and return JSON.
Useful for correlation, trend analysis, and incident investigation.
"""
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, Query

from core.dependencies import get_store
from db.store import EventStore

router = APIRouter(prefix="/query", tags=["query"])


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------

@router.get("/events")
def get_events(
    client_id:  Optional[str]      = Query(None, description="Filter by client hostname"),
    event_type: Optional[str]      = Query(None, description="'sysmon' or 'network'"),
    event_id:   Optional[str]      = Query(None, description="Sysmon event ID (e.g. 1=process, 3=network, 11=file)"),
    from_ts:    Optional[datetime] = Query(None, description="ISO-8601 start time"),
    to_ts:      Optional[datetime] = Query(None, description="ISO-8601 end time"),
    limit:      int                = Query(200, le=1000),
    offset:     int                = Query(0),
    store: EventStore = Depends(get_store),
):
    return store.query_events(client_id, event_type, event_id, from_ts, to_ts, limit, offset)


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------

@router.get("/alerts")
def get_alerts(
    client_id:           Optional[str]      = Query(None),
    severity:            Optional[str]      = Query(None, description="low | medium | high | critical"),
    mitre_technique_id:  Optional[str]      = Query(None, description="ATT&CK technique, e.g. T1059.001"),
    from_ts:             Optional[datetime] = Query(None),
    to_ts:               Optional[datetime] = Query(None),
    limit:               int                = Query(200, le=1000),
    offset:              int                = Query(0),
    store: EventStore = Depends(get_store),
):
    return store.query_alerts(client_id, severity, mitre_technique_id, from_ts, to_ts, limit, offset)


# ---------------------------------------------------------------------------
# Timeline  (event counts by hour — useful for charting)
# ---------------------------------------------------------------------------

@router.get("/timeline")
def get_timeline(
    client_id: Optional[str]      = Query(None),
    from_ts:   Optional[datetime] = Query(None),
    to_ts:     Optional[datetime] = Query(None),
    store: EventStore = Depends(get_store),
):
    """Returns [{hour: "2026-06-08T14:00:00", count: 42}, …]"""
    return store.timeline(client_id, from_ts, to_ts)


# ---------------------------------------------------------------------------
# Top processes  (Sysmon EID 1 — Process Create)
# ---------------------------------------------------------------------------

@router.get("/top-processes")
def get_top_processes(
    client_id: Optional[str] = Query(None),
    limit:     int           = Query(20, le=100),
    store: EventStore = Depends(get_store),
):
    """Returns the most-spawned process images seen in Sysmon EID-1 events."""
    return store.top_processes(client_id, limit)


# ---------------------------------------------------------------------------
# Network connections
# ---------------------------------------------------------------------------

@router.get("/network")
def get_network(
    client_id: Optional[str] = Query(None),
    dest_port: Optional[int] = Query(None, description="Filter by destination port"),
    dest_ip:   Optional[str] = Query(None, description="Filter by destination IP"),
    limit:     int           = Query(200, le=1000),
    store: EventStore = Depends(get_store),
):
    return store.network_connections(client_id, dest_port, dest_ip, limit)


# ---------------------------------------------------------------------------
# Correlation  (process → network within time window)
# ---------------------------------------------------------------------------

@router.get("/correlate/process-network")
def correlate_process_network(
    client_id:      Optional[str] = Query(None),
    window_minutes: int           = Query(5, description="Seconds after process start to look for network activity"),
    limit:          int           = Query(100, le=500),
    store: EventStore = Depends(get_store),
):
    """
    Joins Sysmon EID-1 (process create) with network events from the same
    client within `window_minutes`.  Useful for spotting lateral movement:
    e.g. cmd.exe spawned and made an outbound connection 30 s later.
    """
    return store.correlate_process_network(client_id, window_minutes, limit)
