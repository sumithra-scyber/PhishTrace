import ipaddress
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urlsplit

from app.schemas.email import ParsedEmail
from app.schemas.findings import Finding, Severity

_TEXT_URL_RE = re.compile(
    r"(?:https?|hxxps?)://[^\s<>'\"\)]+",
    re.IGNORECASE,
)
_DANGEROUS_SCHEMES = {"javascript", "data", "vbscript"}
_PERCENT_ENC_RE = re.compile(r"%[0-9a-fA-F]{2}")

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "rb.gy",
}

SUSPICIOUS_TLDS = {
    "xyz",
    "top",
    "click",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "zip",
    "mov",
}

PROTECTED_BRANDS = {
    "microsoft",
    "google",
    "apple",
    "paypal",
    "amazon",
    "netflix",
    "github",
    "dropbox",
}


@dataclass
class ExtractedURL:
    """Represents a deduplicated URL with its extraction sources and anchor texts."""

    original_url: str
    normalized_url: str
    sources: list[str] = field(default_factory=list)
    anchor_texts: list[str] = field(default_factory=list)


class _HTMLURLExtractor(HTMLParser):
    """Non-executing HTML parser to extract hrefs, anchor text, and visible URLs."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.href_entries: list[tuple[str, str]] = []
        self.visible_chunks: list[str] = []
        self._in_anchor: bool = False
        self._current_href: str | None = None
        self._anchor_text_parts: list[str] = []
        self._skip_depth: int = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        if tag_lower in ("script", "style"):
            self._skip_depth += 1
            return

        if tag_lower == "a":
            attr_map = {k.lower(): (v or "") for k, v in attrs}
            href = attr_map.get("href", "").strip()
            if href:
                self._in_anchor = True
                self._current_href = href
                self._anchor_text_parts = []

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if tag_lower in ("script", "style") and self._skip_depth > 0:
            self._skip_depth -= 1
            return

        if tag_lower == "a" and self._in_anchor and self._current_href is not None:
            anchor_text = " ".join(self._anchor_text_parts).strip()
            self.href_entries.append((self._current_href, anchor_text))
            self._in_anchor = False
            self._current_href = None
            self._anchor_text_parts = []

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._in_anchor:
            self._anchor_text_parts.append(data.strip())
        if data.strip():
            self.visible_chunks.append(data.strip())


def _refang_url(url: str) -> str:
    """Convert defanged URL notation (hxxp, [.]) into standard form for parsing."""
    refanged = re.sub(r"^hxxps://", "https://", url, flags=re.IGNORECASE)
    refanged = re.sub(r"^hxxp://", "http://", refanged, flags=re.IGNORECASE)
    return refanged.replace("[.]", ".")


def _is_defanged(url: str) -> bool:
    return bool(re.match(r"^hxxps?://", url, re.I)) or "[.]" in url


def _is_relative_url(url: str) -> bool:
    lowered = url.lower().strip()
    if lowered.startswith(("http://", "https://", "hxxp://", "hxxps://")):
        return False
    if any(lowered.startswith(f"{scheme}:") for scheme in _DANGEROUS_SCHEMES):
        return False
    return True


def extract_urls(parsed: ParsedEmail) -> list[ExtractedURL]:
    """Extract and deduplicate URLs from plain-text and HTML email bodies."""
    by_url: dict[str, ExtractedURL] = {}

    def _add(raw_url: str, source: str, anchor_text: str | None = None) -> None:
        cleaned = raw_url.strip().rstrip(".,;)>")
        if not cleaned or _is_relative_url(cleaned):
            return
        if cleaned not in by_url:
            by_url[cleaned] = ExtractedURL(
                original_url=cleaned,
                normalized_url=_refang_url(cleaned),
            )
        entry = by_url[cleaned]
        if source not in entry.sources:
            entry.sources.append(source)
        if anchor_text and anchor_text not in entry.anchor_texts:
            entry.anchor_texts.append(anchor_text)

    if parsed.body.plain_text:
        for match in _TEXT_URL_RE.findall(parsed.body.plain_text):
            _add(match, "body.plain_text")

    if parsed.body.html:
        extractor = _HTMLURLExtractor()
        try:
            extractor.feed(parsed.body.html)
            extractor.close()
        except Exception:
            pass

        for href, anchor_text in extractor.href_entries:
            _add(href, "body.html.href", anchor_text)

        visible_text = " ".join(extractor.visible_chunks)
        for match in _TEXT_URL_RE.findall(visible_text):
            _add(match, "body.html.text")

    return list(by_url.values())


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (ca != cb)))
        prev = curr
    return prev[-1]


def _safe_split(url: str):
    try:
        return urlsplit(url)
    except ValueError:
        return None


def _is_ip_host(host: str) -> bool:
    if not host:
        return False
    stripped = host.strip("[]")
    try:
        ipaddress.ip_address(stripped)
        return True
    except ValueError:
        return False


def analyze_single_url(entry: ExtractedURL) -> list[Finding]:
    """Run all offline URL checks on a single ExtractedURL."""
    findings: list[Finding] = []
    source_loc = ", ".join(entry.sources) or "body"
    parts = _safe_split(entry.normalized_url)

    if parts is None:
        return []

    scheme = (parts.scheme or "").lower()
    if scheme in ("javascript", "vbscript"):
        findings.append(
            Finding(
                finding_id="URL-001",
                title="Executable URL scheme detected",
                description=f"The URL uses the '{scheme}:' scheme, which can execute client-side scripts.",
                severity=Severity.HIGH,
                supporting_evidence=[f"Original URL: {entry.original_url}"],
                source_location=source_loc,
                recommended_action="Do not click or open this link; treat as potentially malicious.",
            )
        )
        return findings

    if scheme == "data":
        is_image_data = entry.normalized_url.lower().startswith("data:image/")
        findings.append(
            Finding(
                finding_id="URL-012",
                title="Data URI scheme detected",
                description=(
                    "The URL uses an inline 'data:' URI."
                    if is_image_data
                    else "The URL uses a non-image 'data:' URI, which can embed HTML or script payloads."
                ),
                severity=Severity.INFO if is_image_data else Severity.MEDIUM,
                supporting_evidence=[f"Original URL: {entry.original_url}"],
                source_location=source_loc,
                recommended_action="Inspect non-image data URIs before rendering or opening.",
            )
        )
        return findings

    if parts.username is not None or parts.password is not None:
        has_password = parts.password is not None
        findings.append(
            Finding(
                finding_id="URL-002",
                title="Embedded credentials in URL",
                description="The URL contains userinfo (@) credentials, which can obscure the true destination host.",
                severity=Severity.HIGH if has_password else Severity.MEDIUM,
                supporting_evidence=[
                    f"Original URL: {entry.original_url}",
                    f"Username present: {parts.username or '(empty)'}",
                    f"Password present: {'yes' if has_password else 'no'}",
                ],
                source_location=source_loc,
                recommended_action="Inspect the actual host after '@' and do not follow the link.",
            )
        )

    host = (parts.hostname or "").lower()
    if not host:
        return findings

    if _is_ip_host(host):
        findings.append(
            Finding(
                finding_id="URL-003",
                title="IP-address-based URL",
                description="The URL points directly to an IP address rather than a domain name.",
                severity=Severity.MEDIUM,
                supporting_evidence=[f"Host: {host}", f"Original URL: {entry.original_url}"],
                source_location=source_loc,
                recommended_action="Verify why a raw IP address is used instead of an organization domain.",
            )
        )
        return findings

    if host in URL_SHORTENERS:
        findings.append(
            Finding(
                finding_id="URL-004",
                title="Known URL shortener used",
                description="The URL uses a shortening service that hides the final destination.",
                severity=Severity.LOW,
                supporting_evidence=[f"Shortener host: {host}", f"Original URL: {entry.original_url}"],
                source_location=source_loc,
                recommended_action="Do not visit blindly; expand safely in an isolated environment if needed.",
            )
        )

    labels = [lbl for lbl in host.split(".") if lbl]
    tld = labels[-1] if labels else ""
    if tld in SUSPICIOUS_TLDS:
        findings.append(
            Finding(
                finding_id="URL-005",
                title="Suspicious top-level domain (TLD)",
                description=f"The URL uses the '.{tld}' TLD, which is frequently abused in phishing campaigns.",
                severity=Severity.LOW,
                supporting_evidence=[f"Host: {host}"],
                source_location=source_loc,
                recommended_action="Corroborate the domain's legitimacy before trusting the link.",
            )
        )

    has_non_ascii = any(ord(ch) > 127 for ch in host)
    has_punycode = any(lbl.startswith("xn--") for lbl in labels)
    if has_non_ascii or has_punycode:
        # Check for mixed ASCII + non-ASCII within the same label (common homograph indicator)
        mixed_script = any(
            any(ord(c) <= 127 and c.isalpha() for c in lbl) and any(ord(c) > 127 for c in lbl)
            for lbl in labels
        )
        if mixed_script:
            findings.append(
                Finding(
                    finding_id="URL-011",
                    title="Mixed-script Unicode homograph indicator",
                    description="A domain label mixes ASCII and non-ASCII characters, a strong homograph spoofing indicator.",
                    severity=Severity.HIGH,
                    supporting_evidence=[f"Host: {host}", f"Original URL: {entry.original_url}"],
                    source_location=source_loc,
                    recommended_action="Inspect the Punycode representation for brand impersonation.",
                )
            )
        else:
            findings.append(
                Finding(
                    finding_id="URL-006",
                    title="Internationalized domain name (IDN / Punycode) present",
                    description="The URL uses an IDN/Punycode domain. IDNs are legitimate globally but warrant visual verification.",
                    severity=Severity.INFO,
                    supporting_evidence=[f"Host: {host}", f"Original URL: {entry.original_url}"],
                    source_location=source_loc,
                    recommended_action="Verify the rendered domain matches the expected organization.",
                )
            )

    if len(labels) >= 2:
        sld = labels[-2]
        for brand in PROTECTED_BRANDS:
            if sld == brand:
                continue
            if (len(sld) >= 4 and _levenshtein(sld, brand) <= 1) or (
                brand in sld and "-" in sld
            ):
                findings.append(
                    Finding(
                        finding_id="URL-007",
                        title="Potential brand typosquatting domain",
                        description=f"The domain '{host}' closely resembles protected brand '{brand}'.",
                        severity=Severity.MEDIUM,
                        supporting_evidence=[f"Host: {host}", f"Resembled brand: {brand}"],
                        source_location=source_loc,
                        recommended_action="Verify the official domain of the referenced brand.",
                    )
                )
                break

    for anchor in entry.anchor_texts:
        anchor_match = _TEXT_URL_RE.search(anchor)
        if anchor_match:
            anchor_parts = _safe_split(_refang_url(anchor_match.group(0)))
            anchor_host = (anchor_parts.hostname or "").lower() if anchor_parts else ""
            if anchor_host and anchor_host != host:
                findings.append(
                    Finding(
                        finding_id="URL-008",
                        title="Misleading anchor text URL",
                        description="The visible link text displays a different domain than the actual href destination.",
                        severity=Severity.HIGH,
                        supporting_evidence=[
                            f"Visible anchor: {anchor}",
                            f"Actual destination host: {host}",
                        ],
                        source_location=source_loc,
                        recommended_action="Treat as deceptive linking; do not click.",
                    )
                )
                break

    if len(labels) >= 4:
        findings.append(
            Finding(
                finding_id="URL-009",
                title="Deep subdomain structure",
                description=f"The URL host has {len(labels)} domain labels; depth alone is not malicious but can obscure the registrable domain.",
                severity=Severity.INFO,
                supporting_evidence=[f"Host: {host}"],
                source_location=source_loc,
                recommended_action="Focus on the rightmost two domain labels to identify the true owner.",
            )
        )

    if _is_defanged(entry.original_url) or len(_PERCENT_ENC_RE.findall(entry.original_url)) >= 3:
        findings.append(
            Finding(
                finding_id="URL-010",
                title="URL obfuscation or defanging detected",
                description="The URL uses defanged notation or heavy percent-encoding.",
                severity=Severity.MEDIUM,
                supporting_evidence=[f"Original URL: {entry.original_url}"],
                source_location=source_loc,
                recommended_action="Inspect the decoded URL carefully before taking action.",
            )
        )

    return findings


def analyze_urls(parsed: ParsedEmail) -> list[Finding]:
    """Extract and analyze all URLs in a ParsedEmail offline."""
    extracted = extract_urls(parsed)
    findings: list[Finding] = []
    for entry in extracted:
        findings.extend(analyze_single_url(entry))
    return findings
