import hashlib
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser

from app.core.exceptions import EmailParsingError
from app.schemas.email import (
    AttachmentMetadata,
    AuthenticationHeaders,
    EmailBody,
    ParsedEmail,
)


def _decode_part_text(part: EmailMessage) -> str:
    """Safely decode a text/plain or text/html MIME part to string."""
    try:
        content = part.get_content()
        if isinstance(content, str):
            return content
    except Exception:
        pass

    payload = part.get_payload(decode=True)
    if not payload:
        return ""

    charset = part.get_content_charset() or "utf-8"
    return payload.decode(charset, errors="replace")


def _extract_recipients(msg: EmailMessage) -> list[str]:
    """Extract and normalize recipient header values from To and Cc."""
    recipients: list[str] = []
    for header_name in ("To", "Cc"):
        for value in msg.get_all(header_name, []):
            parts = [item.strip() for item in str(value).split(",") if item.strip()]
            recipients.extend(parts)
    return recipients


def _extract_raw_headers(msg: EmailMessage) -> dict[str, list[str]]:
    """Collect all headers into a case-preserving dictionary of lists."""
    headers: dict[str, list[str]] = {}
    for key, value in msg.items():
        headers.setdefault(key, []).append(str(value))
    return headers


def parse_eml_bytes(raw_bytes: bytes) -> ParsedEmail:
    """Safely parse raw .eml bytes into a structured ParsedEmail model."""
    if not raw_bytes:
        raise EmailParsingError("Cannot parse empty email bytes.")

    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    except Exception as exc:
        raise EmailParsingError(f"Failed to parse .eml content: {exc}") from exc

    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[AttachmentMetadata] = []

    for part in msg.walk():
        if part.is_multipart():
            continue

        content_disposition = part.get_content_disposition()
        filename = part.get_filename()
        content_type = part.get_content_type()

        is_attachment = (
            content_disposition == "attachment"
            or filename is not None
            or content_type not in ("text/plain", "text/html")
        )

        if is_attachment:
            payload = part.get_payload(decode=True) or b""
            sha256_hash = hashlib.sha256(payload).hexdigest()
            attachments.append(
                AttachmentMetadata(
                    filename=filename,
                    content_type=content_type,
                    size_bytes=len(payload),
                    sha256=sha256_hash,
                    content_disposition=content_disposition,
                )
            )
            continue

        text = _decode_part_text(part)
        if content_type == "text/plain" and text:
            plain_parts.append(text)
        elif content_type == "text/html" and text:
            html_parts.append(text)

    auth_headers = AuthenticationHeaders(
        authentication_results=[str(v) for v in msg.get_all("Authentication-Results", [])],
        received_spf=[str(v) for v in msg.get_all("Received-SPF", [])],
        dkim_signature=[str(v) for v in msg.get_all("DKIM-Signature", [])],
    )

    return ParsedEmail(
        sender=str(msg["From"]) if msg["From"] is not None else None,
        recipients=_extract_recipients(msg),
        subject=str(msg["Subject"]) if msg["Subject"] is not None else None,
        date=str(msg["Date"]) if msg["Date"] is not None else None,
        message_id=str(msg["Message-ID"]) if msg["Message-ID"] is not None else None,
        reply_to=str(msg["Reply-To"]) if msg["Reply-To"] is not None else None,
        return_path=str(msg["Return-Path"]) if msg["Return-Path"] is not None else None,
        received_headers=[str(v) for v in msg.get_all("Received", [])],
        auth_headers=auth_headers,
        body=EmailBody(
            plain_text="\n".join(plain_parts) if plain_parts else None,
            html="\n".join(html_parts) if html_parts else None,
        ),
        attachments=attachments,
        raw_headers=_extract_raw_headers(msg),
    )
