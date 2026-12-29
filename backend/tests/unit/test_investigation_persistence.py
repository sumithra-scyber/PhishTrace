from pathlib import Path
from unittest.mock import patch

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import Session, sessionmaker

from app.db.base import Base
from app.db.models.investigation import Investigation, InvestigationFinding
from app.db.repositories.investigation_repository import save_investigation
from app.schemas.analysis import AnalysisResult, AnalysisStatus
from app.schemas.email import EmailBody, ParsedEmail
from app.schemas.findings import Finding, Severity
from app.schemas.risk import AssessmentStatus, RiskAssessment, RiskLevel


def _make_memory_session() -> Session:
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(bind=engine)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False)()


def test_save_investigation_with_multiple_findings() -> None:
    db = _make_memory_session()
    try:
        parsed = ParsedEmail(
            sender="attacker@evil.test",
            recipients=["victim@company.com"],
            subject="Urgent",
            date="Tue, 29 Dec 2026 12:00:00 +0000",
            body=EmailBody(plain_text="hi"),
        )
        findings = [
            Finding(
                finding_id="HDR-001",
                title="Mismatch",
                description="desc",
                severity=Severity.MEDIUM,
                supporting_evidence=["ev1"],
                source_location="headers.Reply-To",
                recommended_action="act",
            ),
            Finding(
                finding_id="URL-003",
                title="IP URL",
                description="desc",
                severity=Severity.HIGH,
                supporting_evidence=["ev2"],
                source_location="body.plain_text",
                recommended_action="act",
            ),
        ]
        result = AnalysisResult(
            analysis_id="11111111-1111-1111-1111-111111111111",
            status=AnalysisStatus.COMPLETED,
            total_findings=2,
            findings=findings,
            risk_assessment=RiskAssessment(
                risk_level=RiskLevel.HIGH,
                assessment_status=AssessmentStatus.COMPLETE,
                risk_reasons=["IP URL"],
                evidence_categories=["header", "url"],
            ),
        )

        saved = save_investigation(db, filename="phish.eml", parsed=parsed, result=result)
        assert saved.id == "11111111-1111-1111-1111-111111111111"
        assert saved.risk_level == "high"
        assert saved.total_findings == 2
        assert len(saved.findings) == 2
        assert {f.finding_id for f in saved.findings} == {"HDR-001", "URL-003"}
    finally:
        db.close()


def test_save_investigation_with_zero_findings() -> None:
    db = _make_memory_session()
    try:
        result = AnalysisResult(
            analysis_id="22222222-2222-2222-2222-222222222222",
            status=AnalysisStatus.COMPLETED,
            total_findings=0,
            findings=[],
            risk_assessment=RiskAssessment(
                risk_level=RiskLevel.INFORMATIONAL,
                assessment_status=AssessmentStatus.COMPLETE,
                risk_reasons=["No security findings detected."],
            ),
        )
        saved = save_investigation(
            db, filename="clean.eml", parsed=ParsedEmail(), result=result
        )
        assert saved.total_findings == 0
        assert saved.findings == []
        assert saved.risk_level == "informational"
    finally:
        db.close()


def test_delete_investigation_cascades_to_findings() -> None:
    db = _make_memory_session()
    try:
        result = AnalysisResult(
            analysis_id="33333333-3333-3333-3333-333333333333",
            status=AnalysisStatus.COMPLETED,
            total_findings=1,
            findings=[
                Finding(
                    finding_id="CNT-001",
                    title="Empty subject",
                    description="desc",
                    severity=Severity.LOW,
                    supporting_evidence=["ev"],
                    source_location="headers.Subject",
                    recommended_action="act",
                )
            ],
        )
        saved = save_investigation(
            db, filename="test.eml", parsed=ParsedEmail(), result=result
        )
        db.delete(saved)
        db.commit()

        assert db.query(Investigation).count() == 0
        assert db.query(InvestigationFinding).count() == 0
    finally:
        db.close()


def test_save_investigation_rolls_back_on_error() -> None:
    db = _make_memory_session()
    try:
        result = AnalysisResult(
            analysis_id="44444444-4444-4444-4444-444444444444",
            status=AnalysisStatus.COMPLETED,
            total_findings=0,
            findings=[],
        )
        with patch.object(db, "commit", side_effect=RuntimeError("db write failed")):
            with pytest.raises(RuntimeError, match="db write failed"):
                save_investigation(
                    db, filename="fail.eml", parsed=ParsedEmail(), result=result
                )
        assert db.query(Investigation).count() == 0
    finally:
        db.close()


def test_alembic_upgrade_and_downgrade_on_isolated_sqlite(tmp_path: Path) -> None:
    db_file = tmp_path / "alembic_test.db"
    db_url = f"sqlite+pysqlite:///{db_file}"
    backend_dir = Path(__file__).resolve().parents[2]

    cfg = Config(str(backend_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_dir / "alembic"))

    with patch("app.core.config.settings.database_url", db_url):
        command.upgrade(cfg, "head")
        engine = create_engine(db_url)
        try:
            tables = set(inspect(engine).get_table_names())
            assert {"investigations", "investigation_findings"}.issubset(tables)
        finally:
            engine.dispose()

        command.downgrade(cfg, "base")
        engine = create_engine(db_url)
        try:
            tables_after = set(inspect(engine).get_table_names())
            assert "investigations" not in tables_after
            assert "investigation_findings" not in tables_after
        finally:
            engine.dispose()
