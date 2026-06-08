from datetime import datetime, timezone
from sqlalchemy import (
    Column, Integer, String, DateTime, JSON, Text, ForeignKey
)
from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    pass


class Client(Base):
    __tablename__ = "clients"

    client_id       = Column(String, primary_key=True)
    hostname        = Column(String)
    environment     = Column(String)
    description     = Column(String)
    first_seen      = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    last_seen       = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    logs_received   = Column(Integer, default=0)
    batches_received = Column(Integer, default=0)


class Event(Base):
    __tablename__ = "events"

    id              = Column(Integer, primary_key=True, autoincrement=True)
    client_id       = Column(String, ForeignKey("clients.client_id"), index=True, nullable=False)
    event_type      = Column(String, index=True)   # "sysmon" | "network"
    # Sysmon-specific
    event_id        = Column(String, index=True)   # Sysmon event ID (1=process, 3=network, …)
    record_id       = Column(Integer)
    sysmon_ts       = Column(String)               # original Sysmon timestamp string
    # Network-specific (also populated from Sysmon EID 3 EventData)
    source_ip       = Column(String)
    dest_ip         = Column(String)
    dest_port       = Column(Integer, index=True)
    protocol        = Column(String)
    # Full raw payload
    event_data      = Column(JSON)
    ingested_at     = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)


class Alert(Base):
    __tablename__ = "alerts"

    id                   = Column(Integer, primary_key=True, autoincrement=True)
    client_id            = Column(String, ForeignKey("clients.client_id"), index=True, nullable=False)
    event_row_id         = Column(Integer, ForeignKey("events.id"))
    detector             = Column(String)
    severity             = Column(String, index=True)   # low | medium | high | critical
    message              = Column(Text)
    mitre_tactic         = Column(String)
    mitre_technique_id   = Column(String, index=True)   # e.g. "T1059.001"
    mitre_technique_name = Column(String)
    triggered_at         = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)
