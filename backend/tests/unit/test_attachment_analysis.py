from app.modules.attachment_analysis.analyzer import (
    analyze_attachments,
    check_file_signature,
    check_size_anomalies,
)
from app.schemas.email import AttachmentMetadata, ParsedEmail
from app.schemas.findings import Severity


def _att(
    filename: str | None = "doc.pdf",
    content_type: str = "application/pdf",
    size_bytes: int = 1024,
) -> AttachmentMetadata:
    return AttachmentMetadata(
        filename=filename,
        content_type=content_type,
        size_bytes=size_bytes,
        sha256="a" * 64,
        content_disposition="attachment",
    )


def test_benign_pdf_attachment_produces_no_findings() -> None:
    parsed = ParsedEmail(attachments=[_att("report.pdf", "application/pdf", 2048)])
    assert analyze_attachments(parsed) == []


def test_executable_and_double_extension_attachments() -> None:
    parsed = ParsedEmail(
        attachments=[
            _att("invoice.pdf.exe", "application/x-msdownload", 4096),
            _att("script.ps1", "text/plain", 512),
        ]
    )
    findings = analyze_attachments(parsed)
    ids = {f.finding_id for f in findings}
    assert {"ATT-001", "ATT-002"}.issubset(ids)
    assert all(f.severity == Severity.HIGH for f in findings if f.finding_id in ("ATT-001", "ATT-002"))


def test_mime_mismatch_macro_and_archive_attachments() -> None:
    parsed = ParsedEmail(
        attachments=[
            _att("statement.pdf", "application/x-msdownload", 1024),
            _att("budget.xlsm", "application/vnd.ms-excel.sheet.macroEnabled.12", 2048),
            _att("bundle.zip", "application/zip", 4096),
        ]
    )
    ids = {f.finding_id for f in analyze_attachments(parsed)}
    assert {"ATT-003", "ATT-005", "ATT-006"}.issubset(ids)


def test_suspicious_filename_and_missing_metadata() -> None:
    parsed = ParsedEmail(
        attachments=[
            _att("invoice\u202efdp.exe", "application/octet-stream", 100),
            _att(None, "application/octet-stream", 50),
        ]
    )
    ids = {f.finding_id for f in analyze_attachments(parsed)}
    assert "ATT-004" in ids


def test_empty_and_large_attachments() -> None:
    empty_findings = check_size_anomalies(_att("empty.pdf", "application/pdf", 0))
    assert len(empty_findings) == 1
    assert empty_findings[0].finding_id == "ATT-007"
    assert empty_findings[0].severity == Severity.LOW

    large_findings = check_size_anomalies(
        _att("big.pdf", "application/pdf", 10 * 1024 * 1024),
        large_threshold_bytes=5 * 1024 * 1024,
    )
    assert len(large_findings) == 1
    assert large_findings[0].finding_id == "ATT-007"
    assert large_findings[0].severity == Severity.INFO


def test_file_signature_mismatch_with_synthetic_bytes() -> None:
    att = _att("harmless.pdf", "application/pdf", 64)
    findings = check_file_signature(att, raw_bytes=b"MZ\x90\x00fake-pe")
    assert len(findings) == 1
    assert findings[0].finding_id == "ATT-008"
    assert findings[0].severity == Severity.HIGH
