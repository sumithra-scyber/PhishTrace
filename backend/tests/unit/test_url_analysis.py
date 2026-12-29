from app.modules.url_analysis.analyzer import analyze_urls, extract_urls
from app.schemas.email import EmailBody, ParsedEmail
from app.schemas.findings import Severity


def test_benign_business_urls_produce_no_findings() -> None:
    parsed = ParsedEmail(
        body=EmailBody(
            plain_text="Docs are at https://docs.company.com/q4/plan",
            html="<p>See <a href='https://docs.company.com/q4/plan'>Q4 Plan</a></p>",
        )
    )
    extracted = extract_urls(parsed)
    assert len(extracted) == 1
    assert set(extracted[0].sources) == {"body.plain_text", "body.html.href"}
    assert analyze_urls(parsed) == []


def test_ip_address_and_shortener_urls() -> None:
    parsed = ParsedEmail(
        body=EmailBody(
            plain_text="Visit http://192.168.1.50/login or https://bit.ly/3xYz99"
        )
    )
    ids = {f.finding_id for f in analyze_urls(parsed)}
    assert {"URL-003", "URL-004"}.issubset(ids)


def test_dangerous_schemes_and_embedded_credentials() -> None:
    parsed = ParsedEmail(
        body=EmailBody(
            html=(
                "<a href='javascript:alert(1)'>Click</a> "
                "<a href='https://user:pass@evil-host.com/login'>Login</a>"
            )
        )
    )
    findings = analyze_urls(parsed)
    ids = {f.finding_id for f in findings}
    assert {"URL-001", "URL-002"}.issubset(ids)
    assert all(f.severity == Severity.HIGH for f in findings if f.finding_id in ("URL-001", "URL-002"))


def test_homograph_typosquatting_and_suspicious_tld() -> None:
    parsed = ParsedEmail(
        body=EmailBody(
            plain_text=(
                "https://xn--pple-43d.com/verify "
                "https://microsft.xyz/update"
            )
        )
    )
    ids = {f.finding_id for f in analyze_urls(parsed)}
    assert {"URL-006", "URL-007", "URL-005"}.issubset(ids)


def test_misleading_anchor_text_and_deep_subdomain() -> None:
    parsed = ParsedEmail(
        body=EmailBody(
            html="<a href='https://login.auth.verify.evil-domain.com/x'>https://portal.microsoft.com</a>"
        )
    )
    ids = {f.finding_id for f in analyze_urls(parsed)}
    assert {"URL-008", "URL-009"}.issubset(ids)


def test_defanged_and_encoded_urls_and_malformed_url() -> None:
    parsed = ParsedEmail(
        body=EmailBody(
            plain_text=(
                "hxxp://evil[.]com/%61%62%63 "
                "https://[invalid-ipv6 "
                "/relative/path"
            )
        )
    )
    ids = {f.finding_id for f in analyze_urls(parsed)}
    assert "URL-010" in ids


def test_benign_idn_vs_mixed_script_homograph() -> None:
    benign_idn = ParsedEmail(body=EmailBody(plain_text="https://xn--bcher-kva.example/books"))
    findings_idn = analyze_urls(benign_idn)
    assert len(findings_idn) == 1
    assert findings_idn[0].finding_id == "URL-006"
    assert findings_idn[0].severity == Severity.INFO

    mixed_script = ParsedEmail(body=EmailBody(plain_text="https://аpple.com/login"))
    findings_mixed = analyze_urls(mixed_script)
    assert any(f.finding_id == "URL-011" and f.severity == Severity.HIGH for f in findings_mixed)


def test_data_uri_image_vs_html_and_username_only_userinfo() -> None:
    parsed = ParsedEmail(
        body=EmailBody(
            html=(
                "<a href='data:image/png;base64,AAAA'>Logo</a> "
                "<a href='data:text/html,<script>alert(1)</script>'>Payload</a> "
                "<a href='https://alice@company.com/profile'>Click here</a>"
            )
        )
    )
    findings = analyze_urls(parsed)
    by_id = {f.finding_id: f for f in findings}
    assert by_id["URL-002"].severity == Severity.MEDIUM
    assert any("Username present: alice" in e for e in by_id["URL-002"].supporting_evidence)
    assert "URL-008" not in by_id
    data_findings = [f for f in findings if f.finding_id == "URL-012"]
    assert {f.severity for f in data_findings} == {Severity.INFO, Severity.MEDIUM}

