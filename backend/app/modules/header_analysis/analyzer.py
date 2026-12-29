import re
from email.utils import parseaddr

from app.schemas.email import ParsedEmail
from app.schemas.findings import Finding, Severity

_EMAIL_IN_NAME_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")

# Common ESP / mailing-service bounce domains that legitimately differ from From
_KNOWN_ESP_DOMAINS = {
    "amazonses.com",
    "sendgrid.net",
    "mailgun.org",
    "mandrillapp.com",
    "mailchimp.com",
    "sparkpostmail.com",
    "postmarkapp.com",
}


def _extract_domain(address: str) -> str:
    """Return lowercase domain part of an email address, or empty string."""
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip().lower()


def _domains_related(domain_a: str, domain_b: str) -> bool:
    """Check if two domains are identical or share a parent/subdomain relationship."""
    if not domain_a or not domain_b:
        return False
    return (
        domain_a == domain_b
        or domain_a.endswith(f".{domain_b}")
        or domain_b.endswith(f".{domain_a}")
    )


def _is_known_esp_bounce(return_domain: str, return_local: str) -> bool:
    """Heuristic check for common legitimate ESP/SRS bounce addresses."""
    if any(_domains_related(return_domain, esp) for esp in _KNOWN_ESP_DOMAINS):
        return True
    lowered_local = return_local.lower()
    return lowered_local.startswith(("srs0=", "srs1=", "prvs=", "bounces+"))


def check_from_reply_to_mismatch(parsed: ParsedEmail) -> list[Finding]:
    """Detect when Reply-To points to a different domain than From."""
    if not parsed.sender or not parsed.reply_to:
        return []

    _, from_addr = parseaddr(parsed.sender)
    _, reply_addr = parseaddr(parsed.reply_to)
    from_domain = _extract_domain(from_addr)
    reply_domain = _extract_domain(reply_addr)

    if not from_domain or not reply_domain or _domains_related(from_domain, reply_domain):
        return []

    return [
        Finding(
            finding_id="HDR-001",
            title="From and Reply-To domain mismatch",
            description=(
                "The Reply-To address uses a different domain than the From address, "
                "which can redirect replies to an attacker-controlled mailbox."
            ),
            severity=Severity.MEDIUM,
            supporting_evidence=[
                f"From: {from_addr} (domain: {from_domain})",
                f"Reply-To: {reply_addr} (domain: {reply_domain})",
            ],
            source_location="headers.Reply-To",
            recommended_action="Verify whether the Reply-To domain is legitimately associated with the sender before replying.",
        )
    ]


def check_return_path_mismatch(parsed: ParsedEmail) -> list[Finding]:
    """Detect Return-Path domain differences while accounting for legitimate ESPs."""
    if not parsed.sender or not parsed.return_path:
        return []

    _, from_addr = parseaddr(parsed.sender)
    _, return_addr = parseaddr(parsed.return_path)
    from_domain = _extract_domain(from_addr)
    return_domain = _extract_domain(return_addr)

    if not from_domain or not return_domain or _domains_related(from_domain, return_domain):
        return []

    return_local = return_addr.split("@", 1)[0] if "@" in return_addr else ""
    if _is_known_esp_bounce(return_domain, return_local):
        return [
            Finding(
                finding_id="HDR-002",
                title="Return-Path differs via mailing service",
                description=(
                    "The Return-Path domain differs from the From domain, which is common "
                    "for legitimate email service providers (ESPs) or SRS-forwarded mail."
                ),
                severity=Severity.INFO,
                supporting_evidence=[
                    f"From: {from_addr}",
                    f"Return-Path: {return_addr}",
                ],
                source_location="headers.Return-Path",
                recommended_action="Confirm the sending service is authorized by the sender's SPF/DKIM alignment.",
            )
        ]

    return [
        Finding(
            finding_id="HDR-003",
            title="From and Return-Path domain mismatch",
            description=(
                "The Return-Path (envelope sender) domain differs from the visible From domain, "
                "which may indicate spoofing or unauthorized third-party relaying."
            ),
            severity=Severity.LOW,
            supporting_evidence=[
                f"From: {from_addr} (domain: {from_domain})",
                f"Return-Path: {return_addr} (domain: {return_domain})",
            ],
            source_location="headers.Return-Path",
            recommended_action="Correlate Return-Path with SPF alignment and Received headers.",
        )
    ]


def check_display_name_impersonation(parsed: ParsedEmail) -> list[Finding]:
    """Detect display names that embed a different email address/domain than From."""
    if not parsed.sender:
        return []

    display_name, from_addr = parseaddr(parsed.sender)
    from_domain = _extract_domain(from_addr)
    if not display_name or not from_domain:
        return []

    match = _EMAIL_IN_NAME_RE.search(display_name)
    if not match:
        return []

    claimed_domain = match.group(1).lower()
    if _domains_related(claimed_domain, from_domain):
        return []

    return [
        Finding(
            finding_id="HDR-004",
            title="Display name contains mismatched email domain",
            description=(
                "The sender's display name contains an email address whose domain differs "
                "from the actual From address domain, a common display-name spoofing technique."
            ),
            severity=Severity.HIGH,
            supporting_evidence=[
                f"Display name: {display_name}",
                f"Actual From address: {from_addr}",
            ],
            source_location="headers.From",
            recommended_action="Treat sender identity as unverified and inspect full headers.",
        )
    ]


def check_received_chain(parsed: ParsedEmail) -> list[Finding]:
    """Inspect Received header chain for missing or anomalous routing information."""
    findings: list[Finding] = []
    received = parsed.received_headers

    if not received:
        findings.append(
            Finding(
                finding_id="HDR-005",
                title="Missing Received routing headers",
                description=(
                    "No Received headers were found. Legitimate external emails normally "
                    "contain at least one Received hop added by the receiving mail server."
                ),
                severity=Severity.MEDIUM,
                supporting_evidence=["Received header count: 0"],
                source_location="headers.Received",
                recommended_action="Verify how this .eml file was exported or whether headers were stripped.",
            )
        )
        return findings

    if len(received) > 10:
        findings.append(
            Finding(
                finding_id="HDR-006",
                title="Unusually long Received header chain",
                description=(
                    f"The email traversed {len(received)} Received hops, which may indicate "
                    "complex forwarding, relay obfuscation, or injected headers."
                ),
                severity=Severity.LOW,
                supporting_evidence=[f"Received hop count: {len(received)}"],
                source_location="headers.Received",
                recommended_action="Review the Received chain from bottom to top for anomalous relays.",
            )
        )

    return findings


def check_authentication_headers(parsed: ParsedEmail) -> list[Finding]:
    """Evaluate authentication-related headers without blindly trusting self-asserted claims."""
    auth = parsed.auth_headers
    has_any_auth = bool(
        auth.authentication_results or auth.received_spf or auth.dkim_signature
    )

    if not has_any_auth:
        return [
            Finding(
                finding_id="HDR-007",
                title="No email authentication headers present",
                description=(
                    "No Authentication-Results, Received-SPF, or DKIM-Signature headers were found. "
                    "Sender authenticity cannot be established from headers alone."
                ),
                severity=Severity.LOW,
                supporting_evidence=[
                    "Authentication-Results: none",
                    "Received-SPF: none",
                    "DKIM-Signature: none",
                ],
                source_location="headers.Authentication",
                recommended_action="Do not assume sender authenticity; corroborate with other indicators.",
            )
        ]

    evidence: list[str] = []
    if auth.authentication_results:
        evidence.append(f"Authentication-Results count: {len(auth.authentication_results)}")
    if auth.received_spf:
        evidence.append(f"Received-SPF count: {len(auth.received_spf)}")
    if auth.dkim_signature:
        evidence.append(f"DKIM-Signature count: {len(auth.dkim_signature)}")

    return [
        Finding(
            finding_id="HDR-008",
            title="Authentication headers present (unverified)",
            description=(
                "Authentication-related headers are present, but header text alone is not "
                "cryptographically verified here and may be forged if not added by a trusted "
                "receiving mail server."
            ),
            severity=Severity.INFO,
            supporting_evidence=evidence,
            source_location="headers.Authentication",
            recommended_action="Confirm Authentication-Results was written by your trusted boundary MX.",
        )
    ]


def analyze_headers(parsed: ParsedEmail) -> list[Finding]:
    """Run all independent header analysis checks on a ParsedEmail."""
    findings: list[Finding] = []
    findings.extend(check_from_reply_to_mismatch(parsed))
    findings.extend(check_return_path_mismatch(parsed))
    findings.extend(check_display_name_impersonation(parsed))
    findings.extend(check_received_chain(parsed))
    findings.extend(check_authentication_headers(parsed))
    return findings
