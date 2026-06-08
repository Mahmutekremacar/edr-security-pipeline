"""
EventStore — single-responsibility class that owns all DB reads and writes.

One instance is created at startup (via dependencies.py) and shared across
all requests.  All public methods open their own session so callers do not
need to manage transactions.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import func, text
from sqlalchemy.orm import Session

from db.database import SessionLocal
from db.models import Alert, Client, Event
from schemas.logs import PolymorphicLogEvent


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _extract_network_fields(event: PolymorphicLogEvent) -> Dict[str, Any]:
    """Pull source/dest IP and port from both network and Sysmon EID-3 events."""
    fields: Dict[str, Any] = {}
    if event.event_type == "network":
        fields["source_ip"] = getattr(event, "source_ip", None)
        fields["dest_ip"]   = getattr(event, "dest_ip", None)
        fields["dest_port"] = getattr(event, "dest_port", None)
        fields["protocol"]  = getattr(event, "protocol", None)
    elif event.event_type == "sysmon":
        if str(getattr(event, "event_id", "")) == "3":
            ed = getattr(event, "EventData", {}) or {}
            fields["source_ip"] = ed.get("SourceIp")
            fields["dest_ip"]   = ed.get("DestinationIp")
            try:
                fields["dest_port"] = int(ed.get("DestinationPort", 0)) or None
            except (TypeError, ValueError):
                fields["dest_port"] = None
            fields["protocol"] = ed.get("Protocol")
    return fields


# ---------------------------------------------------------------------------
# EventStore
# ---------------------------------------------------------------------------

class EventStore:

    # ------------------------------------------------------------------
    # Write side
    # ------------------------------------------------------------------

    def upsert_client(
        self,
        client_id: str,
        hostname: Optional[str],
        log_delta: int = 0,
        batch_delta: int = 0,
    ) -> None:
        with SessionLocal() as db:
            client = db.get(Client, client_id)
            if client is None:
                client = Client(
                    client_id=client_id,
                    hostname=hostname,
                    first_seen=_utcnow(),
                    last_seen=_utcnow(),
                    logs_received=log_delta,
                    batches_received=batch_delta,
                )
                db.add(client)
            else:
                if hostname:
                    client.hostname = hostname
                client.last_seen = _utcnow()
                client.logs_received   += log_delta
                client.batches_received += batch_delta
            db.commit()

    def save_events(
        self,
        client_id: str,
        messages: List[PolymorphicLogEvent],
    ) -> List[int]:
        """Persist a batch of events and return the list of new row IDs."""
        rows = []
        for msg in messages:
            net = _extract_network_fields(msg)
            ed = getattr(msg, "EventData", None) or {}
            rows.append(Event(
                client_id   = client_id,
                event_type  = msg.event_type,
                event_id    = str(getattr(msg, "event_id", "") or ""),
                record_id   = getattr(msg, "record_id", None),
                sysmon_ts   = str(getattr(msg, "timestamp", "") or ""),
                source_ip   = net.get("source_ip"),
                dest_ip     = net.get("dest_ip"),
                dest_port   = net.get("dest_port"),
                protocol    = net.get("protocol"),
                event_data  = ed,
                ingested_at = _utcnow(),
            ))

        with SessionLocal() as db:
            db.add_all(rows)
            db.flush()
            ids = [r.id for r in rows]
            db.commit()
        return ids

    def save_alerts(
        self,
        client_id: str,
        alert_details: List[Dict[str, Any]],
        event_row_ids: List[int],
    ) -> None:
        """
        Persist alerts produced by the detection pipeline.

        alert_details entries: {"detector": str, "severity": str,
                                "message": str, "event_index": int}
        event_index is the position in the batch that triggered the alert.
        """
        rows = []
        for a in alert_details:
            idx = a.get("event_index", 0)
            event_row_id = event_row_ids[idx] if idx < len(event_row_ids) else None
            rows.append(Alert(
                client_id            = client_id,
                event_row_id         = event_row_id,
                detector             = a.get("detector", "unknown"),
                severity             = a.get("severity", "medium"),
                message              = a.get("message", ""),
                mitre_tactic         = a.get("mitre_tactic", ""),
                mitre_technique_id   = a.get("mitre_technique_id", ""),
                mitre_technique_name = a.get("mitre_technique_name", ""),
                triggered_at         = _utcnow(),
            ))

        if not rows:
            return

        with SessionLocal() as db:
            db.add_all(rows)
            db.commit()

    # ------------------------------------------------------------------
    # Query side
    # ------------------------------------------------------------------

    def query_events(
        self,
        client_id: Optional[str] = None,
        event_type: Optional[str] = None,
        event_id: Optional[str] = None,
        from_ts: Optional[datetime] = None,
        to_ts: Optional[datetime] = None,
        limit: int = 200,
        offset: int = 0,
    ) -> List[Dict]:
        with SessionLocal() as db:
            q = db.query(Event)
            if client_id:
                q = q.filter(Event.client_id == client_id)
            if event_type:
                q = q.filter(Event.event_type == event_type)
            if event_id:
                q = q.filter(Event.event_id == event_id)
            if from_ts:
                q = q.filter(Event.ingested_at >= from_ts)
            if to_ts:
                q = q.filter(Event.ingested_at <= to_ts)
            q = q.order_by(Event.ingested_at.desc()).offset(offset).limit(limit)
            return [_event_to_dict(r) for r in q.all()]

    def query_alerts(
        self,
        client_id: Optional[str] = None,
        severity: Optional[str] = None,
        mitre_technique_id: Optional[str] = None,
        from_ts: Optional[datetime] = None,
        to_ts: Optional[datetime] = None,
        limit: int = 200,
        offset: int = 0,
    ) -> List[Dict]:
        with SessionLocal() as db:
            q = db.query(Alert)
            if client_id:
                q = q.filter(Alert.client_id == client_id)
            if severity:
                q = q.filter(Alert.severity == severity.lower())
            if mitre_technique_id:
                q = q.filter(Alert.mitre_technique_id == mitre_technique_id)
            if from_ts:
                q = q.filter(Alert.triggered_at >= from_ts)
            if to_ts:
                q = q.filter(Alert.triggered_at <= to_ts)
            q = q.order_by(Alert.triggered_at.desc()).offset(offset).limit(limit)
            return [_alert_to_dict(r) for r in q.all()]

    def timeline(
        self,
        client_id: Optional[str] = None,
        from_ts: Optional[datetime] = None,
        to_ts: Optional[datetime] = None,
    ) -> List[Dict]:
        """Return event counts bucketed by hour."""
        with SessionLocal() as db:
            # SQLite strftime truncates to hour
            hour_expr = func.strftime("%Y-%m-%dT%H:00:00", Event.ingested_at)
            q = (
                db.query(hour_expr.label("hour"), func.count().label("count"))
                .group_by(hour_expr)
                .order_by(hour_expr)
            )
            if client_id:
                q = q.filter(Event.client_id == client_id)
            if from_ts:
                q = q.filter(Event.ingested_at >= from_ts)
            if to_ts:
                q = q.filter(Event.ingested_at <= to_ts)
            return [{"hour": row.hour, "count": row.count} for row in q.all()]

    def top_processes(
        self,
        client_id: Optional[str] = None,
        limit: int = 20,
    ) -> List[Dict]:
        """Top spawned process images from Sysmon EventID 1 (Process Create)."""
        with SessionLocal() as db:
            image_expr = func.json_extract(Event.event_data, "$.Image")
            q = (
                db.query(image_expr.label("image"), func.count().label("count"))
                .filter(Event.event_type == "sysmon", Event.event_id == "1")
                .group_by(image_expr)
                .order_by(func.count().desc())
                .limit(limit)
            )
            if client_id:
                q = q.filter(Event.client_id == client_id)
            return [{"image": row.image, "count": row.count} for row in q.all()]

    def network_connections(
        self,
        client_id: Optional[str] = None,
        dest_port: Optional[int] = None,
        dest_ip: Optional[str] = None,
        limit: int = 200,
    ) -> List[Dict]:
        """All recorded network connections, optionally filtered."""
        with SessionLocal() as db:
            q = db.query(Event).filter(
                (Event.event_type == "network") |
                ((Event.event_type == "sysmon") & (Event.event_id == "3"))
            )
            if client_id:
                q = q.filter(Event.client_id == client_id)
            if dest_port:
                q = q.filter(Event.dest_port == dest_port)
            if dest_ip:
                q = q.filter(Event.dest_ip == dest_ip)
            q = q.order_by(Event.ingested_at.desc()).limit(limit)
            return [_event_to_dict(r) for r in q.all()]

    def correlate_process_network(
        self,
        client_id: Optional[str] = None,
        window_minutes: int = 5,
        limit: int = 100,
    ) -> List[Dict]:
        """
        Find process-create events (Sysmon EID 1) that have a network-connection
        event (Sysmon EID 3 or type=network) from the same client within
        `window_minutes` after the process started.

        Returns rows with process image, command line, and the matching
        destination IP/port.
        """
        with SessionLocal() as db:
            sql = text("""
                SELECT
                    p.id            AS proc_event_id,
                    p.client_id,
                    p.ingested_at   AS proc_time,
                    json_extract(p.event_data, '$.Image')       AS image,
                    json_extract(p.event_data, '$.CommandLine') AS cmdline,
                    n.dest_ip,
                    n.dest_port,
                    n.ingested_at   AS net_time
                FROM events p
                JOIN events n
                  ON  n.client_id  = p.client_id
                  AND n.ingested_at BETWEEN p.ingested_at
                                       AND datetime(p.ingested_at, '+' || :win || ' minutes')
                  AND (
                        (n.event_type = 'network')
                        OR (n.event_type = 'sysmon' AND n.event_id = '3')
                  )
                WHERE p.event_type = 'sysmon'
                  AND p.event_id   = '1'
                  AND (:cid IS NULL OR p.client_id = :cid)
                ORDER BY p.ingested_at DESC
                LIMIT :lim
            """)
            rows = db.execute(
                sql,
                {"win": window_minutes, "cid": client_id, "lim": limit}
            ).fetchall()
            return [dict(r._mapping) for r in rows]


# ---------------------------------------------------------------------------
# Row serialisers
# ---------------------------------------------------------------------------

def _event_to_dict(r: Event) -> Dict:
    return {
        "id":           r.id,
        "client_id":    r.client_id,
        "event_type":   r.event_type,
        "event_id":     r.event_id,
        "record_id":    r.record_id,
        "sysmon_ts":    r.sysmon_ts,
        "source_ip":    r.source_ip,
        "dest_ip":      r.dest_ip,
        "dest_port":    r.dest_port,
        "protocol":     r.protocol,
        "event_data":   r.event_data,
        "ingested_at":  r.ingested_at.isoformat() if r.ingested_at else None,
    }


def _alert_to_dict(r: Alert) -> Dict:
    return {
        "id":                   r.id,
        "client_id":            r.client_id,
        "event_row_id":         r.event_row_id,
        "detector":             r.detector,
        "severity":             r.severity,
        "message":              r.message,
        "mitre_tactic":         r.mitre_tactic,
        "mitre_technique_id":   r.mitre_technique_id,
        "mitre_technique_name": r.mitre_technique_name,
        "triggered_at":         r.triggered_at.isoformat() if r.triggered_at else None,
    }
