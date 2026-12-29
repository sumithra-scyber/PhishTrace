from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.db.base import Base
from app.db.models.indicator import Indicator, IndicatorType, InvestigationIndicator
from app.db.models.investigation import Investigation
from app.db.repositories.indicator_repository import save_investigation_indicators
from app.modules.ioc_extraction.extractor import extract_indicators
from app.schemas.email import AttachmentMetadata, EmailBody, ParsedEmail


def _make_session() -> Session:
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(bind=engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False)()


def test_extract_indicators_all_types_and_deduplication() -> None:
    parsed = ParsedEmail(
        sender="Alice <Alice@Company.COM>",
        recipients=["bob@company.com", "alice@company.com"],
        reply_to="reply@vendor.org",
        body=EmailBody(
            plain_text="Visit HTTPS://Portal.Vendor.ORG/login?id=123 and http://192.168.1.5/admin"
        ),
        attachments=[
            AttachmentMetadata(
                filename="doc.pdf",
                content_type="application/pdf",
                size_bytes=100,
                sha256="A" * 64,
            )
        ],
    )
    items = extract_indicators(parsed)
    by_key = {(i.indicator_type, i.normalized_value): i for i in items}

    assert (IndicatorType.EMAIL, "alice@company.com") in by_key
    assert (IndicatorType.EMAIL, "bob@company.com") in by_key
    assert (IndicatorType.EMAIL, "reply@vendor.org") in by_key
    assert (IndicatorType.DOMAIN, "company.com") in by_key
    assert (IndicatorType.DOMAIN, "portal.vendor.org") in by_key
    assert (IndicatorType.DOMAIN, "192.168.1.5") not in by_key
    assert (IndicatorType.URL, "https://portal.vendor.org/login?id=123") in by_key
    assert (
        by_key[(IndicatorType.URL, "https://portal.vendor.org/login?id=123")].original_value
        == "HTTPS://Portal.Vendor.ORG/login?id=123"
    )
    assert (IndicatorType.SHA256, "a" * 64) in by_key


def test_extract_indicators_empty_email() -> None:
    assert extract_indicators(ParsedEmail()) == []


def test_save_and_reuse_indicators_across_investigations() -> None:
    db = _make_session()
    try:
        inv1 = Investigation(id="inv-1", analysis_status="completed", total_findings=0)
        inv2 = Investigation(id="inv-2", analysis_status="completed", total_findings=0)
        db.add_all([inv1, inv2])
        db.commit()

        t1 = datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc)
        t2 = t1 + timedelta(hours=2)

        parsed1 = ParsedEmail(sender="Phish@Evil.TEST")
        parsed2 = ParsedEmail(sender="phish@evil.test")

        save_investigation_indicators(
            db, investigation_id="inv-1", indicators=extract_indicators(parsed1), observed_at=t1
        )
        save_investigation_indicators(
            db, investigation_id="inv-2", indicators=extract_indicators(parsed2), observed_at=t2
        )

        indicators = db.query(Indicator).all()
        assert len(indicators) == 2  # 1 email + 1 domain
        email_ind = db.query(Indicator).filter_by(indicator_type="email").one()
        assert email_ind.first_seen_at.replace(tzinfo=None) == t1.replace(tzinfo=None)
        assert email_ind.last_seen_at.replace(tzinfo=None) == t2.replace(tzinfo=None)

        links = db.query(InvestigationIndicator).filter_by(indicator_id=email_ind.id).all()
        assert len(links) == 2
        assert {l.original_value for l in links} == {"Phish@Evil.TEST", "phish@evil.test"}
    finally:
        db.close()


def test_save_investigation_indicators_rolls_back_on_error() -> None:
    db = _make_session()
    try:
        inv = Investigation(id="inv-err", analysis_status="completed", total_findings=0)
        db.add(inv)
        db.commit()

        items = extract_indicators(ParsedEmail(sender="bad@evil.test"))
        with patch.object(db, "commit", side_effect=RuntimeError("db failure")):
            with pytest.raises(RuntimeError, match="db failure"):
                save_investigation_indicators(db, investigation_id="inv-err", indicators=items)

        assert db.query(Indicator).count() == 0
        assert db.query(InvestigationIndicator).count() == 0
    finally:
        db.close()
