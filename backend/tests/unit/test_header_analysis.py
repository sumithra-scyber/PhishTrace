from app.modules.header_analysis.analyzer import (
    analyze_headers,
    check_authentication_headers,
    check_display_name_impersonation,
    check_from_reply_to_mismatch,
    check_received_chain,
    check_return_path_mismatch,
)
from app.schemas.email import AuthenticationHeaders, ParsedEmail
from app.schemas.findings import Severity


def test_from_reply_to_mismatch_detected() -> None:
    parsed = ParsedEmail(
        sender="Support <support@trusted-bank.com>",
        reply_to="collector@evil-domain.test",
    )
    findings = check_from_reply_to_mismatch(parsed)
    assert len(findings) == 1
    assert findings[0].finding_id == "HDR-001"
    assert findings[0].severity == Severity.MEDIUM


def test_from_reply_to_same_or_subdomain_is_benign() -> None:
    parsed = ParsedEmail(
        sender="Support <support@mail.trusted-bank.com>",
        reply_to="help@trusted-bank.com",
    )
    assert check_from_reply_to_mismatch(parsed) == []


def test_return_path_mismatch_unrelated_domain() -> None:
    parsed = ParsedEmail(
        sender="CEO <ceo@company.com>",
        return_path="<bounce@random-attacker.test>",
    )
    findings = check_return_path_mismatch(parsed)
    assert len(findings) == 1
    assert findings[0].finding_id == "HDR-003"
    assert findings[0].severity == Severity.LOW


def test_return_path_known_esp_is_info_not_malicious() -> None:
    parsed = ParsedEmail(
        sender="Newsletter <news@company.com>",
        return_path="<0100018a@us-east-1.amazonses.com>",
    )
    findings = check_return_path_mismatch(parsed)
    assert len(findings) == 1
    assert findings[0].finding_id == "HDR-002"
    assert findings[0].severity == Severity.INFO


def test_display_name_impersonation_detected() -> None:
    parsed = ParsedEmail(
        sender='"admin@microsoft.com" <phisher@evil-domain.test>',
    )
    findings = check_display_name_impersonation(parsed)
    assert len(findings) == 1
    assert findings[0].finding_id == "HDR-004"
    assert findings[0].severity == Severity.HIGH


def test_display_name_matching_domain_is_benign() -> None:
    parsed = ParsedEmail(
        sender='"alerts@company.com" <alerts@company.com>',
    )
    assert check_display_name_impersonation(parsed) == []


def test_received_chain_missing_and_long() -> None:
    missing = ParsedEmail(received_headers=[])
    findings_missing = check_received_chain(missing)
    assert len(findings_missing) == 1
    assert findings_missing[0].finding_id == "HDR-005"

    long_chain = ParsedEmail(received_headers=[f"from hop{i}" for i in range(12)])
    findings_long = check_received_chain(long_chain)
    assert len(findings_long) == 1
    assert findings_long[0].finding_id == "HDR-006"

    normal = ParsedEmail(received_headers=["from mx1 by mx2"])
    assert check_received_chain(normal) == []


def test_authentication_headers_missing_vs_unverified() -> None:
    no_auth = ParsedEmail()
    findings_none = check_authentication_headers(no_auth)
    assert len(findings_none) == 1
    assert findings_none[0].finding_id == "HDR-007"
    assert findings_none[0].severity == Severity.LOW

    with_auth = ParsedEmail(
        auth_headers=AuthenticationHeaders(
            authentication_results=["mx.company.com; spf=pass"],
            dkim_signature=["v=1; a=rsa-sha256; d=company.com"],
        )
    )
    findings_auth = check_authentication_headers(with_auth)
    assert len(findings_auth) == 1
    assert findings_auth[0].finding_id == "HDR-008"
    assert findings_auth[0].severity == Severity.INFO
    assert "unverified" in findings_auth[0].title.lower()


def test_analyze_headers_aggregates_all_checks() -> None:
    parsed = ParsedEmail(
        sender='"ceo@company.com" <spoof@attacker.test>',
        reply_to="drop@reply-collector.test",
        return_path="<b@bounce-relay.test>",
        received_headers=[],
    )
    findings = analyze_headers(parsed)
    ids = {f.finding_id for f in findings}
    assert {"HDR-001", "HDR-003", "HDR-004", "HDR-005", "HDR-007"}.issubset(ids)
