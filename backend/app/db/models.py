"""Relational identity and query fields plus lossless JSON source payloads."""

from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

json_type = JSON().with_variant(JSONB(), "postgresql")


class Base(DeclarativeBase):
    pass


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    __table_args__ = (
        CheckConstraint("cvss_score >= 0 AND cvss_score <= 10", name="ck_cvss_range"),
        CheckConstraint(
            "severity IN ('CRITICAL','HIGH','MEDIUM','LOW','NONE')", name="ck_severity"
        ),
        Index("ix_vulnerabilities_published_cve", "published_at", "cve_id"),
        Index("ix_vulnerabilities_severity", "severity"),
        Index("ix_vulnerabilities_kev", "is_kev"),
    )
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    description: Mapped[str] = mapped_column(Text)
    published_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_modified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    cvss_score: Mapped[float | None] = mapped_column(Float)
    severity: Mapped[str | None] = mapped_column(String(16))
    affected_software: Mapped[list[Any]] = mapped_column(json_type, default=list)
    source_references: Mapped[list[Any]] = mapped_column(json_type, default=list)
    nvd_data: Mapped[dict[str, Any]] = mapped_column(json_type)
    is_kev: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    kev_date_added: Mapped[date | None] = mapped_column(Date)
    cisa_data: Mapped[dict[str, Any] | None] = mapped_column(json_type)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class KevEntry(Base):
    __tablename__ = "kev_entries"
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    date_added: Mapped[date] = mapped_column(Date)
    source_data: Mapped[dict[str, Any]] = mapped_column(json_type)


class SyncState(Base):
    __tablename__ = "sync_states"
    source: Mapped[str] = mapped_column(String(16), primary_key=True)
    last_success_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    watermark: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    metadata_json: Mapped[dict[str, Any]] = mapped_column(json_type, default=dict)


class SyncRun(Base):
    __tablename__ = "sync_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source: Mapped[str] = mapped_column(String(16), index=True)
    status: Mapped[str] = mapped_column(String(16))
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    records_processed: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text)


class Software(Base):
    __tablename__ = "software_inventory"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    owner_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id"), index=True
    )
    name: Mapped[str] = mapped_column(String(120))
    vendor: Mapped[str | None] = mapped_column(String(120))
    product: Mapped[str | None] = mapped_column(String(120))
    installed_version: Mapped[str | None] = mapped_column(String(100))
    cpe23: Mapped[str | None] = mapped_column(String(512))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class SoftwareMatch(Base):
    __tablename__ = "software_matches"
    __table_args__ = (
        CheckConstraint(
            "status IN ('confirmed','possible','unknown')", name="ck_match_status"
        ),
    )
    software_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("software_inventory.id", ondelete="CASCADE"),
        primary_key=True,
    )
    cve_id: Mapped[str] = mapped_column(
        String(32),
        ForeignKey("vulnerabilities.cve_id", ondelete="CASCADE"),
        primary_key=True,
    )
    status: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(Text)
    evidence: Mapped[dict[str, Any]] = mapped_column(json_type)
    fingerprint: Mapped[str] = mapped_column(String(64))
    is_kev: Mapped[bool] = mapped_column(Boolean)
    checked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    owner_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id"), index=True
    )
    dedup_key: Mapped[str] = mapped_column(String(64), unique=True)
    software_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("software_inventory.id", ondelete="SET NULL"), index=True
    )
    software_name: Mapped[str] = mapped_column(String(120))
    cve_id: Mapped[str] = mapped_column(String(32), index=True)
    event: Mapped[str] = mapped_column(String(32))
    confidence: Mapped[str] = mapped_column(String(16))
    summary: Mapped[str] = mapped_column(Text)
    source_references: Mapped[list[Any]] = mapped_column(json_type)
    is_read: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class MonitoringConfig(Base):
    __tablename__ = "monitoring_config"
    __table_args__ = (
        CheckConstraint("id = 1", name="ck_monitoring_singleton"),
        CheckConstraint(
            "interval_seconds >= 60 AND interval_seconds <= 604800",
            name="ck_monitoring_interval",
        ),
        CheckConstraint(
            "sync_window_hours >= 1 AND sync_window_hours <= 2880",
            name="ck_monitoring_window",
        ),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    enabled: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false"
    )
    interval_seconds: Mapped[int] = mapped_column(
        Integer, default=3600, server_default="3600"
    )
    sync_window_hours: Mapped[int] = mapped_column(
        Integer, default=1, server_default="1"
    )
    index_after_sync: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false"
    )
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class MonitoringRun(Base):
    __tablename__ = "monitoring_runs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    status: Mapped[str] = mapped_column(String(16))
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    details: Mapped[dict[str, Any]] = mapped_column(json_type, default=dict)
    error: Mapped[str | None] = mapped_column(Text)


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    username: Mapped[str] = mapped_column(String(50), unique=True)
    password_hash: Mapped[str] = mapped_column(Text)
    is_active: Mapped[bool] = mapped_column(
        Boolean, default=True, server_default="true"
    )
    is_admin: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class AuthSession(Base):
    __tablename__ = "auth_sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    csrf_token: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
