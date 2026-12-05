"""Tables. Nothing here ever holds a raw prompt, a raw response, a vault value or a
plaintext API key: only hashes, labels, numbers and redacted text."""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, DateTime, Float, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class ApiKey(Base):
    __tablename__ = "api_keys"

    key_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    tenant: Mapped[str] = mapped_column(String(64), index=True)
    name: Mapped[str] = mapped_column(String(128))
    key_hash: Mapped[str] = mapped_column(String(64))  # SHA-256 hex of the full key
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=None)


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True
    )
    request_id: Mapped[str] = mapped_column(String(32), index=True)
    endpoint: Mapped[str] = mapped_column(String(32))  # "chat" | "analyze"
    tenant: Mapped[str | None] = mapped_column(String(64), index=True)
    key_id: Mapped[str | None] = mapped_column(String(32))
    policy: Mapped[str] = mapped_column(String(64))
    decision: Mapped[str] = mapped_column(String(16), index=True)  # inbound ALLOW/REDACT/BLOCK
    status_code: Mapped[int] = mapped_column(Integer)
    risk_score: Mapped[int] = mapped_column(Integer)
    risk_level: Mapped[str] = mapped_column(String(16))
    injection_score: Mapped[float] = mapped_column(Float)
    # ",PII,SECRET," style, so filtering with LIKE works on SQLite and Postgres alike.
    categories: Mapped[str] = mapped_column(String(256), default=",")
    entity_types: Mapped[str] = mapped_column(String(1024), default=",")
    # Detections without values: category, entity type, confidence, detector, offsets.
    detections: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    outbound_decision: Mapped[str | None] = mapped_column(String(16), default=None)
    outbound_entity_types: Mapped[str] = mapped_column(String(1024), default=",")
    provider: Mapped[str | None] = mapped_column(String(32), default=None)
    model: Mapped[str | None] = mapped_column(String(128), default=None)
    error: Mapped[str | None] = mapped_column(String(64), default=None)  # an error kind only
    timings_ms: Mapped[dict[str, float]] = mapped_column(JSON, default=dict)
    total_ms: Mapped[float] = mapped_column(Float)
    redacted_prompt: Mapped[str | None] = mapped_column(Text, default=None)
    prompt_hash: Mapped[str] = mapped_column(String(64), index=True)  # HMAC-SHA256, salted


class PolicyChange(Base):
    __tablename__ = "policy_changes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    name: Mapped[str] = mapped_column(String(64))
    version: Mapped[int] = mapped_column(Integer)
    source: Mapped[str] = mapped_column(String(16))  # "file" | "yaml"
    yaml: Mapped[str] = mapped_column(Text)


class DashboardSession(Base):
    """A dashboard login. Only the SHA-256 of the cookie's session id is stored."""

    __tablename__ = "dashboard_sessions"

    id_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    role: Mapped[str] = mapped_column(String(16))
    created: Mapped[float] = mapped_column(Float)  # unix time
    last_seen: Mapped[float] = mapped_column(Float, index=True)


class AuthEvent(Base):
    """Who did what on the admin surface: logins, logouts and policy changes.
    The actor is "admin-key", "session:<hash prefix>" or "anonymous"; never a secret."""

    __tablename__ = "auth_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True
    )
    event: Mapped[str] = mapped_column(String(32))
    actor: Mapped[str] = mapped_column(String(64))
    detail: Mapped[str | None] = mapped_column(String(128), default=None)
