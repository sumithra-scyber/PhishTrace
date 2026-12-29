import asyncio
import hashlib
import io
from email.message import EmailMessage

import pytest
from fastapi import UploadFile

from app.core.exceptions import EmailParsingError, EmailValidationError
from app.modules.ingestion.parser import parse_eml_bytes
from app.modules.ingestion.validator import read_and_validate_upload, validate_eml_upload


def _build_multipart_eml() -> bytes:
    msg = EmailMessage()
    msg["From"] = "Security Alert <alert@example-bank.com>"
    msg["To"] = "victim@company.com, soc@company.com"
    msg["Cc"] = "audit@company.com"
    msg["Subject"] = "Urgent: Verify your account"
    msg["Date"] = "Mon, 29 Dec 2026 12:00:00 +0000"
    msg["Message-ID"] = "<abc123@example-bank.com>"
    msg["Reply-To"] = "support@evil-domain.test"
    msg["Return-Path"] = "<bounce@evil-domain.test>"
    msg["Received"] = "from mail.evil-domain.test by mx.company.com; Mon, 29 Dec 2026 12:00:00 +0000"
    msg["Authentication-Results"] = "mx.company.com; spf=fail; dkim=none"
    msg["Received-SPF"] = "fail (mx.company.com: domain does not designate)"
    msg["DKIM-Signature"] = "v=1; a=rsa-sha256; d=evil-domain.test; s=sel1;"

    msg.set_content("Please verify your account immediately.")
    msg.add_alternative(
        "<html><body><p>Please <a href='http://evil-domain.test/login'>verify</a>.</p></body></html>",
        subtype="html",
    )
    msg.add_attachment(
        b"MZ-fake-payload",
        maintype="application",
        subtype="octet-stream",
        filename="invoice.pdf.exe",
    )
    return msg.as_bytes()


def test_validate_eml_upload_accepts_valid_eml() -> None:
    raw = _build_multipart_eml()
    validate_eml_upload("suspicious.eml", raw)


@pytest.mark.parametrize(
    "filename,content,expected_msg",
    [
        (None, b"From: a@b.com\n\nhi", "valid filename"),
        ("malware.exe", b"From: a@b.com\n\nhi", "Only .eml files"),
        ("empty.eml", b"", "empty"),
        ("nulls.eml", b"From: a@b.com\x00\n\nhi", "null bytes"),
        ("noheaders.eml", b"just some random text without colons", "RFC 5322 email headers"),
        ("badheader.eml", b"not a header: value\n\nbody", "RFC 5322 email headers"),
    ],
)
def test_validate_eml_upload_rejects_invalid_inputs(
    filename: str | None, content: bytes, expected_msg: str
) -> None:
    with pytest.raises(EmailValidationError, match=expected_msg):
        validate_eml_upload(filename, content)


def test_validate_eml_upload_rejects_oversized_file() -> None:
    raw = b"From: a@b.com\n\n" + (b"A" * 200)
    with pytest.raises(EmailValidationError, match="exceeds maximum allowed"):
        validate_eml_upload("big.eml", raw, max_size_bytes=50)


def test_parse_eml_bytes_extracts_all_fields_and_attachment_metadata() -> None:
    raw = _build_multipart_eml()
    parsed = parse_eml_bytes(raw)

    assert parsed.sender == "Security Alert <alert@example-bank.com>"
    assert parsed.recipients == [
        "victim@company.com",
        "soc@company.com",
        "audit@company.com",
    ]
    assert parsed.subject == "Urgent: Verify your account"
    assert parsed.date == "Tue, 29 Dec 2026 12:00:00 +0000"
    assert parsed.message_id == "<abc123@example-bank.com>"
    assert parsed.reply_to == "support@evil-domain.test"
    assert parsed.return_path == "<bounce@evil-domain.test>"
    assert len(parsed.received_headers) == 1
    assert len(parsed.auth_headers.authentication_results) == 1
    assert len(parsed.auth_headers.received_spf) == 1
    assert len(parsed.auth_headers.dkim_signature) == 1
    assert "verify your account" in (parsed.body.plain_text or "").lower()
    assert "<a href=" in (parsed.body.html or "")

    assert len(parsed.attachments) == 1
    att = parsed.attachments[0]
    assert att.filename == "invoice.pdf.exe"
    assert att.content_type == "application/octet-stream"
    assert att.size_bytes == len(b"MZ-fake-payload")
    assert att.sha256 == hashlib.sha256(b"MZ-fake-payload").hexdigest()
    assert att.content_disposition == "attachment"


def test_parse_eml_bytes_rejects_empty_bytes() -> None:
    with pytest.raises(EmailParsingError, match="empty"):
        parse_eml_bytes(b"")


def test_validate_eml_allows_null_bytes_in_mime_attachment_body() -> None:
    raw = (
        b"From: sender@example.com\r\n"
        b"Subject: Binary part\r\n"
        b"\r\n"
        b"Body with binary\x00null\x00bytes inside attachment payload."
    )
    validate_eml_upload("binary_part.eml", raw)


def test_read_and_validate_upload_streams_and_accepts_valid_eml() -> None:
    raw = _build_multipart_eml()
    upload = UploadFile(filename="valid.eml", file=io.BytesIO(raw))

    result = asyncio.run(read_and_validate_upload(upload, max_size_bytes=len(raw) + 100, chunk_size=32))
    assert result == raw


def test_read_and_validate_upload_rejects_oversized_stream_early() -> None:
    raw = b"From: a@b.com\r\n\r\n" + (b"X" * 500)
    upload = UploadFile(filename="oversized.eml", file=io.BytesIO(raw))

    with pytest.raises(EmailValidationError, match="exceeds maximum allowed"):
        asyncio.run(read_and_validate_upload(upload, max_size_bytes=100, chunk_size=32))

