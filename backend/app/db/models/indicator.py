import uuid
from datetime import datetime, timezone
from enum import StrEnum

from sqlalchemy import DateTime, ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


class IndicatorType(StrEnum):
    """Supported security indicator types."""

    EMAIL = "email"
    DOMAIN = "domain"
    URL = "url"
    SHA256 = "sha256"


class Indicator(Base):
    """Unique normalized security indicator observed across investigations."""

    __tablename__ = "indicators"
    __table_args__ = (
        UniqueConstraint(
            "indicator_type",
            "normalized_value",
            name="uq_indicators_type_value",
        ),
    )

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    indicator_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    normalized_value: Mapped[str] = mapped_column(
        String(2048), nullable=False, index=True
    )
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    investigation_links: Mapped[list["InvestigationIndicator"]] = relationship(
        back_populates="indicator",
        cascade="all, delete-orphan",
    )


class InvestigationIndicator(Base):
    """Association linking an Investigation to an Indicator with observation context."""

    __tablename__ = "investigation_indicators"
    __table_args__ = (
        UniqueConstraint(
            "investigation_id",
            "indicator_id",
            name="uq_investigation_indicator",
        ),
    )

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    investigation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    indicator_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("indicators.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    original_value: Mapped[str] = mapped_column(String(2048), nullable=False)
    source_location: Mapped[str] = mapped_column(String(255), nullable=False)
    context: Mapped[str | None] = mapped_column(String(255), nullable=True)
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )

    indicator: Mapped["Indicator"] = relationship(back_populates="investigation_links")
