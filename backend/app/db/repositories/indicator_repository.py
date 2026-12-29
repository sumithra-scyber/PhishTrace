from datetime import datetime, timezone

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.models.indicator import Indicator, InvestigationIndicator
from app.modules.ioc_extraction.extractor import ExtractedIndicator


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def save_investigation_indicators(
    db: Session,
    *,
    investigation_id: str,
    indicators: list[ExtractedIndicator],
    observed_at: datetime | None = None,
) -> list[InvestigationIndicator]:
    """Persist indicators, reuse existing records, and link them atomically."""
    if not indicators:
        return []

    timestamp = observed_at or datetime.now(timezone.utc)
    links: list[InvestigationIndicator] = []

    try:
        for item in indicators:
            existing = (
                db.query(Indicator)
                .filter(
                    Indicator.indicator_type == item.indicator_type.value,
                    Indicator.normalized_value == item.normalized_value,
                )
                .first()
            )

            if existing is not None:
                if _as_utc(timestamp) > _as_utc(existing.last_seen_at):
                    existing.last_seen_at = timestamp
                if _as_utc(timestamp) < _as_utc(existing.first_seen_at):
                    existing.first_seen_at = timestamp
                indicator = existing
            else:
                indicator = Indicator(
                    indicator_type=item.indicator_type.value,
                    normalized_value=item.normalized_value,
                    first_seen_at=timestamp,
                    last_seen_at=timestamp,
                    created_at=timestamp,
                )
                db.add(indicator)
                db.flush()

            existing_link = (
                db.query(InvestigationIndicator)
                .filter(
                    InvestigationIndicator.investigation_id == investigation_id,
                    InvestigationIndicator.indicator_id == indicator.id,
                )
                .first()
            )
            if existing_link is None:
                link = InvestigationIndicator(
                    investigation_id=investigation_id,
                    indicator_id=indicator.id,
                    original_value=item.original_value,
                    source_location=item.source_location,
                    context=item.context,
                    observed_at=timestamp,
                )
                db.add(link)
                links.append(link)

        db.commit()
        return links
    except Exception:
        db.rollback()
        raise
