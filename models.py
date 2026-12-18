"""
SQLAlchemy models for AuthGuard.

Same SQLite file, same shape of data as before — this just replaces hand
written sqlite3/JSON string plumbing with an ORM layer (Phase 1 foundation
from the NexusGuard spec), so future features (projects/targets, RBAC,
scan scheduling) have real relational models to attach to.
"""

import json
from datetime import datetime, timezone

from sqlalchemy import create_engine, String, Integer, Text, DateTime, ForeignKey, Boolean
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker

DATABASE_URL = "sqlite:///scans.db"

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(80), unique=True, nullable=False)
    password: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=lambda: datetime.now(timezone.utc))

    scans: Mapped[list["Scan"]] = relationship(back_populates="user", cascade="all, delete-orphan")


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(80), nullable=False)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=True)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    status_code: Mapped[str] = mapped_column(String(20), default="—")
    response_time: Mapped[str] = mapped_column(String(20), default="—")
    server: Mapped[str] = mapped_column(String(200), default="—")
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    risk_tier: Mapped[str] = mapped_column(String(20), default="Unknown")
    findings_json: Mapped[str] = mapped_column(Text, default="[]")
    headers_json: Mapped[str] = mapped_column(Text, default="{}")
    summary_json: Mapped[str] = mapped_column(Text, default="{}")
    scan_date: Mapped[str] = mapped_column(String(20), default="")
    scan_time: Mapped[str] = mapped_column(String(20), default="")

    user: Mapped["User"] = relationship(back_populates="scans")


# ── Live monitoring ──────────────────────────────────────────────────────────
# All timestamps below are naive UTC (see monitor._now()).

class Monitor(Base):
    """A target that is watched continuously: a cheap availability probe every
    `check_interval` minutes, plus an optional full security re-scan every
    `scan_interval` minutes (0 = probes only)."""
    __tablename__ = "monitors"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    check_interval: Mapped[int] = mapped_column(Integer, default=5)     # minutes
    scan_interval: Mapped[int] = mapped_column(Integer, default=360)    # minutes, 0 = off
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    webhook_url: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime)
    next_check: Mapped[datetime] = mapped_column(DateTime, index=True)
    next_scan: Mapped[datetime] = mapped_column(DateTime, nullable=True, index=True)
    last_check_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
    state: Mapped[str] = mapped_column(String(10), default="unknown")   # unknown | up | down
    last_status: Mapped[str] = mapped_column(String(20), default="")
    last_ms: Mapped[int] = mapped_column(Integer, nullable=True)
    fail_count: Mapped[int] = mapped_column(Integer, default=0)
    last_scan_id: Mapped[int] = mapped_column(Integer, nullable=True)
    last_score: Mapped[int] = mapped_column(Integer, nullable=True)
    last_tier: Mapped[str] = mapped_column(String(20), default="")


class MonitorCheck(Base):
    """One availability probe result (kept for the latency sparkline)."""
    __tablename__ = "monitor_checks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    monitor_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    ts: Mapped[datetime] = mapped_column(DateTime)
    up: Mapped[bool] = mapped_column(Boolean, default=False)
    status_code: Mapped[str] = mapped_column(String(20), default="")
    response_ms: Mapped[int] = mapped_column(Integer, nullable=True)
    error: Mapped[str] = mapped_column(Text, default="")


class MonitorEvent(Base):
    """Alert/event feed: down, recovered, new_finding, resolved, tier_change..."""
    __tablename__ = "monitor_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    monitor_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    username: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    kind: Mapped[str] = mapped_column(String(30), nullable=False)
    severity: Mapped[str] = mapped_column(String(10), default="info")
    message: Mapped[str] = mapped_column(Text, default="")
    scan_id: Mapped[int] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime)


def init_db():
    Base.metadata.create_all(engine)


def get_session():
    return SessionLocal()


def scan_to_dict(scan: "Scan") -> dict:
    d = {
        "id": scan.id,
        "username": scan.username,
        "url": scan.url,
        "status_code": scan.status_code,
        "response_time": scan.response_time,
        "server": scan.server,
        "risk_score": scan.risk_score,
        "risk_tier": scan.risk_tier,
        "scan_date": scan.scan_date,
        "scan_time": scan.scan_time,
    }
    try:
        d["findings"] = json.loads(scan.findings_json or "[]")
    except Exception:
        d["findings"] = []
    try:
        d["headers"] = json.loads(scan.headers_json or "{}")
    except Exception:
        d["headers"] = {}
    try:
        d["summary"] = json.loads(scan.summary_json or "{}")
    except Exception:
        d["summary"] = {}
    return d
