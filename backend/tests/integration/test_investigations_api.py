from collections.abc import Generator
from email.message import EmailMessage
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.exceptions import EmailParsingError
from app.db.base import Base
from app.db.dependencies import get_db
from app.db.models import investigation as _investigation_models  # noqa: F401
from app.main import app
from app.schemas.analysis import AnalysisResult, AnalysisStatus, ModuleResult, ModuleStatus

client = TestClient(app)


@pytest.fixture(autouse=True)
def _isolated_test_db() -> Generator[None, None, None]:
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    def override_get_db() -> Generator[Session, None, None]:
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        yield
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def _sample_eml_bytes() -> bytes:
    msg = EmailMessage()
    msg["From"] = '"admin@microsoft.com" <phish@evil.test>'
    msg["To"] = "user@company.com"
    msg["Subject"] = "Urgent action required: Verify your password"
    msg.set_content("Enter your password at http://192.168.1.10/login")
    return msg.as_bytes()


def test_successful_investigation() -> None:
    response = client.post(
        "/api/v1/investigations",
        files={"file": ("suspicious.eml", _sample_eml_bytes(), "message/rfc822")},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["analysis_id"]
    assert body["status"] == "completed"
    assert body["total_findings"] == len(body["findings"])
    assert body["total_findings"] > 0
    assert len(body["module_results"]) == 4
    assert body["executed_at"]


def test_invalid_file_extension_returns_400() -> None:
    response = client.post(
        "/api/v1/investigations",
        files={"file": ("payload.exe", _sample_eml_bytes(), "application/octet-stream")},
    )
    assert response.status_code == 400


def test_empty_upload_returns_400() -> None:
    response = client.post(
        "/api/v1/investigations",
        files={"file": ("empty.eml", b"", "message/rfc822")},
    )
    assert response.status_code == 400


def test_invalid_eml_content_returns_400() -> None:
    response = client.post(
        "/api/v1/investigations",
        files={"file": ("bad.eml", b"not an email at all", "message/rfc822")},
    )
    assert response.status_code == 400


def test_oversized_upload_returns_413() -> None:
    with patch("app.modules.ingestion.validator.settings.max_upload_size_bytes", 50):
        response = client.post(
            "/api/v1/investigations",
            files={"file": ("big.eml", _sample_eml_bytes(), "message/rfc822")},
        )
    assert response.status_code == 413


def test_parsing_failure_returns_422() -> None:
    with patch("app.api.v1.investigations.parse_eml_bytes", side_effect=EmailParsingError("bad mime")):
        response = client.post(
            "/api/v1/investigations",
            files={"file": ("broken.eml", _sample_eml_bytes(), "message/rfc822")},
        )
    assert response.status_code == 422


def test_partial_analysis_result_returns_200() -> None:
    partial = AnalysisResult(
        analysis_id="test-partial",
        status=AnalysisStatus.PARTIAL,
        total_findings=0,
        module_results=[
            ModuleResult(module_name="header_analysis", status=ModuleStatus.FAILED, error="RuntimeError: boom"),
            ModuleResult(module_name="content_analysis", status=ModuleStatus.SUCCESS),
        ],
        findings=[],
    )
    with patch("app.api.v1.investigations.run_email_analysis", return_value=partial):
        response = client.post(
            "/api/v1/investigations",
            files={"file": ("partial.eml", _sample_eml_bytes(), "message/rfc822")},
        )
    assert response.status_code == 200
    assert response.json()["status"] == "partial"


def test_all_modules_failing_returns_200_with_failed_status() -> None:
    failed = AnalysisResult(
        analysis_id="test-failed",
        status=AnalysisStatus.FAILED,
        total_findings=0,
        module_results=[
            ModuleResult(module_name="header_analysis", status=ModuleStatus.FAILED, error="err"),
        ],
        findings=[],
    )
    with patch("app.api.v1.investigations.run_email_analysis", return_value=failed):
        response = client.post(
            "/api/v1/investigations",
            files={"file": ("failed.eml", _sample_eml_bytes(), "message/rfc822")},
        )
    assert response.status_code == 200
    assert response.json()["status"] == "failed"


def test_unexpected_internal_error_returns_500_without_leaking_details() -> None:
    with patch("app.api.v1.investigations.run_email_analysis", side_effect=RuntimeError("secret-db-password")):
        response = client.post(
            "/api/v1/investigations",
            files={"file": ("err.eml", _sample_eml_bytes(), "message/rfc822")},
        )
    assert response.status_code == 500
    assert "secret-db-password" not in response.text
