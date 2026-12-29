import re
from html.parser import HTMLParser

from app.schemas.email import ParsedEmail
from app.schemas.findings import Finding, Severity

_URGENCY_PATTERNS = [
    re.compile(r"\b(urgent\s+action\s+required|act\s+immediately|immediate\s+attention)\b", re.I),
    re.compile(r"\b(within\s+24\s+hours|expires?\s+today|final\s+notice|last\s+warning)\b", re.I),
    re.compile(r"\b(account\s+will\s+be\s+(suspended|closed|locked|disabled))\b", re.I),
]

_THREAT_PATTERNS = [
    re.compile(r"\b(legal\s+action|lawsuit|arrest\s+warrant|law\s+enforcement)\b", re.I),
    re.compile(r"\b(unauthorized\s+access\s+detected|security\s+breach|account\s+compromised)\b", re.I),
    re.compile(r"\b(penalt(y|ies)|termination\s+of\s+service)\b", re.I),
]

_AUTHORITY_PATTERNS = [
    re.compile(r"\b(it\s+(helpdesk|support|department)|security\s+team|compliance\s+team)\b", re.I),
    re.compile(r"\b(internal\s+revenue\s+service|irs|hmrc|fbi|ceo|hr\s+department)\b", re.I),
]

_CREDENTIAL_PATTERNS = [
    re.compile(r"\b(enter|verify|confirm|reset|update)\s+(your\s+)?(password|passcode|pin|credentials)\b", re.I),
    re.compile(r"\b(one[- ]time\s+password|otp|2fa\s+code|verification\s+code)\b", re.I),
]

_FINANCIAL_PATTERNS = [
    re.compile(r"\b(wire\s+transfer|gift\s+card|bitcoin|crypto\s+wallet|usdt)\b", re.I),
    re.compile(r"\b(update\s+(your\s+)?(bank|payment|billing)\s+(details|information)|overdue\s+invoice)\b", re.I),
]

_SENSITIVE_INFO_PATTERNS = [
    re.compile(r"\b(social\s+security\s+number|ssn|credit\s+card\s+number|cvv|passport\s+number)\b", re.I),
]

_REWARD_PATTERNS = [
    re.compile(r"\b(you\s+have\s+won|claim\s+your\s+(prize|reward)|lottery\s+winner|congratulations[!,\s]+you)\b", re.I),
]

_HIDDEN_STYLE_RE = re.compile(
    r"(display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0\b|font-size\s*:\s*0(px|pt|em|%)?)",
    re.I,
)
_SENSITIVE_INPUT_RE = re.compile(r"(password|passcode|otp|pin|ssn|cvv|card)", re.I)


class _SafeHTMLInspector(HTMLParser):
    """Non-executing HTML parser to extract visible text, hidden elements, forms, and scripts."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.visible_chunks: list[str] = []
        self.hidden_elements: list[str] = []
        self.has_form: bool = False
        self.sensitive_form_inputs: list[str] = []
        self.script_indicators: list[str] = []
        self._skip_depth: int = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if tag_lower in ("script", "style"):
            self._skip_depth += 1
            if tag_lower == "script":
                self.script_indicators.append("<script> tag")
            return

        for attr_name in attr_map:
            if attr_name.startswith("on"):
                self.script_indicators.append(f"inline handler {attr_name}")

        style_val = attr_map.get("style", "")
        if style_val and _HIDDEN_STYLE_RE.search(style_val):
            self.hidden_elements.append(f"<{tag_lower} style='{style_val[:60]}'>")

        if tag_lower == "form":
            self.has_form = True

        if tag_lower == "input":
            input_type = attr_map.get("type", "").lower()
            input_name = attr_map.get("name", "")
            if input_type == "password" or _SENSITIVE_INPUT_RE.search(input_name):
                self.sensitive_form_inputs.append(
                    f"input(type={input_type or 'text'}, name={input_name or 'unnamed'})"
                )

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in ("script", "style") and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0 and data.strip():
            self.visible_chunks.append(data.strip())


def _inspect_html(html: str) -> _SafeHTMLInspector:
    """Safely parse HTML without executing any scripts."""
    inspector = _SafeHTMLInspector()
    try:
        inspector.feed(html)
        inspector.close()
    except Exception:
        pass
    return inspector


def _collect_matches(text: str, patterns: list[re.Pattern[str]]) -> list[str]:
    """Return unique matched snippets for a list of regex patterns."""
    matches: list[str] = []
    for pattern in patterns:
        for m in pattern.finditer(text):
            snippet = m.group(0).strip()
            if snippet not in matches:
                matches.append(snippet)
    return matches


def check_subject_consistency(parsed: ParsedEmail) -> list[Finding]:
    """Check for missing or empty subject."""
    if not parsed.subject or not parsed.subject.strip():
        return [
            Finding(
                finding_id="CNT-001",
                title="Empty or missing email subject",
                description="The email has no subject line, which can be an indicator of automated or evasive messaging.",
                severity=Severity.LOW,
                supporting_evidence=["Subject is empty or missing"],
                source_location="headers.Subject",
                recommended_action="Review the email body and sender context carefully.",
            )
        ]
    return []


def check_social_engineering_language(
    subject: str, body_text: str
) -> list[Finding]:
    """Analyze subject and body text for social engineering indicators."""
    combined = f"{subject}\n{body_text}".strip()
    if not combined:
        return []

    findings: list[Finding] = []
    checks = [
        ("CNT-002", "Urgency or artificial deadline language", Severity.LOW, _URGENCY_PATTERNS,
         "The email uses urgency or deadline pressure to prompt rapid action."),
        ("CNT-003", "Threat or fear-based language", Severity.MEDIUM, _THREAT_PATTERNS,
         "The email uses threatening or fear-inducing language (e.g., legal action or security breach)."),
        ("CNT-004", "Authority impersonation indicators", Severity.LOW, _AUTHORITY_PATTERNS,
         "The email references authoritative roles or departments often impersonated in phishing."),
        ("CNT-005", "Credential or OTP request", Severity.HIGH, _CREDENTIAL_PATTERNS,
         "The email requests passwords, passcodes, PINs, or one-time verification codes."),
        ("CNT-006", "Financial manipulation or payment request", Severity.MEDIUM, _FINANCIAL_PATTERNS,
         "The email requests wire transfers, gift cards, cryptocurrency, or payment detail updates."),
        ("CNT-007", "Sensitive or confidential information request", Severity.MEDIUM, _SENSITIVE_INFO_PATTERNS,
         "The email requests sensitive personal or financial identifiers (e.g., SSN, card number)."),
        ("CNT-008", "Suspicious reward or prize claim", Severity.MEDIUM, _REWARD_PATTERNS,
         "The email claims the recipient won a prize or reward."),
    ]

    for fid, title, severity, patterns, desc in checks:
        matches = _collect_matches(combined, patterns)
        if matches:
            findings.append(
                Finding(
                    finding_id=fid,
                    title=title,
                    description=desc,
                    severity=severity,
                    supporting_evidence=[f"Matched phrase: '{m}'" for m in matches[:5]],
                    source_location="body.text",
                    recommended_action="Verify the request through an independent, trusted channel before acting.",
                )
            )

    return findings


def check_html_content(parsed: ParsedEmail) -> tuple[list[Finding], str]:
    """Safely inspect HTML body for hidden text, forms, scripts, and plain/HTML mismatch."""
    html = parsed.body.html
    if not html or not html.strip():
        return [], ""

    inspector = _inspect_html(html)
    visible_html_text = " ".join(inspector.visible_chunks)
    findings: list[Finding] = []

    if inspector.hidden_elements:
        findings.append(
            Finding(
                finding_id="CNT-009",
                title="Hidden text or elements in HTML body",
                description="The HTML body contains elements styled to be invisible, a technique used to evade text filters.",
                severity=Severity.MEDIUM,
                supporting_evidence=inspector.hidden_elements[:5],
                source_location="body.html",
                recommended_action="Inspect the raw HTML source for hidden phishing or tracking content.",
            )
        )

    if inspector.has_form and inspector.sensitive_form_inputs:
        findings.append(
            Finding(
                finding_id="CNT-010",
                title="HTML form requesting sensitive input",
                description="The email embeds an HTML form with password or sensitive input fields.",
                severity=Severity.HIGH,
                supporting_evidence=inspector.sensitive_form_inputs[:5],
                source_location="body.html",
                recommended_action="Do not submit credentials via embedded email forms.",
            )
        )

    if inspector.script_indicators:
        findings.append(
            Finding(
                finding_id="CNT-011",
                title="Active script or event handler in HTML body",
                description="The email HTML contains <script> tags or inline JavaScript event handlers.",
                severity=Severity.MEDIUM,
                supporting_evidence=list(dict.fromkeys(inspector.script_indicators))[:5],
                source_location="body.html",
                recommended_action="Ensure HTML email rendering strips scripts and blocks active content.",
            )
        )

    plain = (parsed.body.plain_text or "").strip()
    if plain and visible_html_text:
        plain_words = set(re.findall(r"\w+", plain.lower()))
        html_words = set(re.findall(r"\w+", visible_html_text.lower()))
        if plain_words and html_words:
            overlap = len(plain_words & html_words) / max(len(plain_words), len(html_words))
            if overlap < 0.2 and max(len(plain_words), len(html_words)) >= 10:
                findings.append(
                    Finding(
                        finding_id="CNT-012",
                        title="Plain-text and HTML body content mismatch",
                        description="The visible HTML text differs substantially from the plain-text alternative.",
                        severity=Severity.LOW,
                        supporting_evidence=[f"Word overlap ratio: {overlap:.2f}"],
                        source_location="body",
                        recommended_action="Compare plain-text and HTML parts for deceptive content.",
                    )
                )

    return findings, visible_html_text


def analyze_content(parsed: ParsedEmail) -> list[Finding]:
    """Run all independent content analysis checks on a ParsedEmail."""
    findings: list[Finding] = []
    findings.extend(check_subject_consistency(parsed))

    html_findings, visible_html_text = check_html_content(parsed)
    findings.extend(html_findings)

    body_text = parsed.body.plain_text or visible_html_text or ""
    findings.extend(check_social_engineering_language(parsed.subject or "", body_text))

    return findings
