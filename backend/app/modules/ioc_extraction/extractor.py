import ipaddress
from dataclasses import dataclass
from email.utils import parseaddr
from urllib.parse import urlsplit, urlunsplit

from app.db.models.indicator import IndicatorType
from app.modules.url_analysis.analyzer import extract_urls
from app.schemas.email import ParsedEmail


@dataclass(frozen=True)
class ExtractedIndicator:
    """Normalized indicator with its original observed value and source."""

    indicator_type: IndicatorType
    normalized_value: str
    original_value: str
    source_location: str
    context: str | None = None


def _is_valid_email(addr: str) -> bool:
    if "@" not in addr or " " in addr:
        return False
    local, domain = addr.rsplit("@", 1)
    return bool(local) and "." in domain


def _is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _normalize_url_conservatively(url: str) -> str:
    """Lowercase scheme and host while preserving path, query, and fragment."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url.strip()
    if not parts.scheme or not parts.netloc:
        return url.strip()
    return urlunsplit(
        (
            parts.scheme.lower(),
            parts.netloc.lower(),
            parts.path,
            parts.query,
            parts.fragment,
        )
    )


def extract_indicators(parsed: ParsedEmail) -> list[ExtractedIndicator]:
    """Extract and deduplicate email, domain, URL, and SHA-256 indicators."""
    dedup: dict[tuple[IndicatorType, str], ExtractedIndicator] = {}

    def _add(item: ExtractedIndicator) -> None:
        key = (item.indicator_type, item.normalized_value)
        if key not in dedup:
            dedup[key] = item

    def _add_email_and_domain(raw: str | None, source: str, context: str) -> None:
        if not raw:
            return
        _, addr = parseaddr(raw)
        addr = addr.strip()
        if not _is_valid_email(addr):
            return
        norm_email = addr.lower()
        _add(
            ExtractedIndicator(
                indicator_type=IndicatorType.EMAIL,
                normalized_value=norm_email,
                original_value=addr,
                source_location=source,
                context=context,
            )
        )
        domain = norm_email.rsplit("@", 1)[1]
        if not _is_ip_address(domain):
            _add(
                ExtractedIndicator(
                    indicator_type=IndicatorType.DOMAIN,
                    normalized_value=domain,
                    original_value=addr.rsplit("@", 1)[1],
                    source_location=source,
                    context=f"{context} domain",
                )
            )

    _add_email_and_domain(parsed.sender, "headers.From", "sender")
    _add_email_and_domain(parsed.reply_to, "headers.Reply-To", "reply_to")
    _add_email_and_domain(parsed.return_path, "headers.Return-Path", "return_path")
    for recipient in parsed.recipients:
        _add_email_and_domain(recipient, "headers.To", "recipient")

    for url_entry in extract_urls(parsed):
        norm_url = _normalize_url_conservatively(url_entry.normalized_url)
        source = ", ".join(url_entry.sources) or "body"
        _add(
            ExtractedIndicator(
                indicator_type=IndicatorType.URL,
                normalized_value=norm_url,
                original_value=url_entry.original_url,
                source_location=source,
                context="extracted_url",
            )
        )
        try:
            host = (urlsplit(norm_url).hostname or "").lower()
        except ValueError:
            host = ""
        if host and not _is_ip_address(host):
            _add(
                ExtractedIndicator(
                    indicator_type=IndicatorType.DOMAIN,
                    normalized_value=host,
                    original_value=host,
                    source_location=source,
                    context="url domain",
                )
            )

    for att in parsed.attachments:
        if att.sha256:
            _add(
                ExtractedIndicator(
                    indicator_type=IndicatorType.SHA256,
                    normalized_value=att.sha256.lower(),
                    original_value=att.sha256,
                    source_location=f"attachments[{att.filename or 'unnamed'}]",
                    context=att.filename,
                )
            )

    return list(dedup.values())
