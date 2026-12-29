from unittest.mock import patch

from app.schemas.analysis import AnalysisStatus, ModuleStatus
from app.schemas.email import AttachmentMetadata, AuthenticationHeaders, EmailBody, ParsedEmail
from app.services.analysis_orchestrator import run_email_analysis


def _benign_email() -> ParsedEmail:
    return ParsedEmail(
        sender="Alice <alice@company.com>",
        recipients=["bob@company.com"],
        subject="Weekly Sync",
        received_headers=["from mx1.company.com by mx2.company.com"],
        auth_headers=AuthenticationHeaders(authentication_results=["mx2.company.com; spf=pass"]),
        body=EmailBody(plain_text="See you at 10am."),
    )


def _suspicious_email() -> ParsedEmail:
    return ParsedEmail(
        sender='"admin@microsoft.com" <phish@evil.test>',
        reply_to="drop@evil.test",
        subject="Urgent action required: Verify your password",
        body=EmailBody(plain_text="Enter your password at http://192.168.1.10/login"),
        attachments=[
            AttachmentMetadata(
                filename="invoice.pdf.exe",
                content_type="application/x-msdownload",
                size_bytes=1024,
                sha256="a" * 64,
            )
        ],
    )


def test_all_four_modules_succeed_with_findings() -> None:
    result = run_email_analysis(_suspicious_email())

    assert result.status == AnalysisStatus.COMPLETED
    assert len(result.module_results) == 4
    assert all(m.status == ModuleStatus.SUCCESS for m in result.module_results)
    assert result.total_findings == len(result.findings)
    assert result.total_findings > 0

    prefixes = {f.finding_id.split("-")[0] for f in result.findings}
    assert {"HDR", "CNT", "URL", "ATT"}.issubset(prefixes)


def test_all_modules_succeed_with_zero_findings() -> None:
    parsed = _benign_email()
    with patch("app.services.analysis_orchestrator._ANALYZERS", [
        ("header_analysis", lambda p: []),
        ("content_analysis", lambda p: []),
        ("url_analysis", lambda p: []),
        ("attachment_analysis", lambda p: []),
    ]):
        result = run_email_analysis(parsed)

    assert result.status == AnalysisStatus.COMPLETED
    assert result.total_findings == 0
    assert result.findings == []
    assert all(m.status == ModuleStatus.SUCCESS and m.findings_count == 0 for m in result.module_results)


def test_one_module_fails_others_succeed_partial_status() -> None:
    def failing_header(_parsed: ParsedEmail):
        raise RuntimeError("Header parser crashed")

    with patch("app.services.analysis_orchestrator._ANALYZERS", [
        ("header_analysis", failing_header),
        ("content_analysis", lambda p: []),
        ("url_analysis", lambda p: []),
        ("attachment_analysis", lambda p: []),
    ]):
        result = run_email_analysis(_benign_email())

    assert result.status == AnalysisStatus.PARTIAL
    assert result.module_results[0].status == ModuleStatus.FAILED
    assert "RuntimeError: Header parser crashed" in (result.module_results[0].error or "")
    assert all(m.status == ModuleStatus.SUCCESS for m in result.module_results[1:])


def test_multiple_modules_fail_partial_status() -> None:
    def boom(_parsed: ParsedEmail):
        raise ValueError("bad input")

    with patch("app.services.analysis_orchestrator._ANALYZERS", [
        ("header_analysis", boom),
        ("content_analysis", lambda p: []),
        ("url_analysis", boom),
        ("attachment_analysis", lambda p: []),
    ]):
        result = run_email_analysis(_benign_email())

    assert result.status == AnalysisStatus.PARTIAL
    failed = [m for m in result.module_results if m.status == ModuleStatus.FAILED]
    succeeded = [m for m in result.module_results if m.status == ModuleStatus.SUCCESS]
    assert len(failed) == 2
    assert len(succeeded) == 2


def test_all_modules_fail_failed_status() -> None:
    def boom(_parsed: ParsedEmail):
        raise RuntimeError("total failure")

    with patch("app.services.analysis_orchestrator._ANALYZERS", [
        ("header_analysis", boom),
        ("content_analysis", boom),
        ("url_analysis", boom),
        ("attachment_analysis", boom),
    ]):
        result = run_email_analysis(_benign_email())

    assert result.status == AnalysisStatus.FAILED
    assert result.total_findings == 0
    assert all(m.status == ModuleStatus.FAILED and m.error is not None for m in result.module_results)


def test_empty_parsed_email_handled_gracefully() -> None:
    result = run_email_analysis(ParsedEmail())
    assert result.status == AnalysisStatus.COMPLETED
    assert result.analysis_id
    assert result.executed_at is not None
