from app.modules.risk_assessment.risk_assessment import assess_risk
from app.schemas.analysis import AnalysisStatus, ModuleResult, ModuleStatus
from app.schemas.findings import Finding, Severity
from app.schemas.risk import AssessmentStatus, RiskLevel


def _finding(fid: str, title: str, severity: Severity) -> Finding:
    return Finding(
        finding_id=fid,
        title=title,
        description="desc",
        severity=severity,
        supporting_evidence=["ev"],
        source_location="loc",
        recommended_action="act",
    )


def _mod(name: str, findings: list[Finding] | None = None, failed: bool = False) -> ModuleResult:
    if failed:
        return ModuleResult(module_name=name, status=ModuleStatus.FAILED, error="boom")
    items = findings or []
    return ModuleResult(
        module_name=name,
        status=ModuleStatus.SUCCESS,
        findings_count=len(items),
        findings=items,
    )


def test_critical_finding_produces_critical_risk() -> None:
    res = assess_risk(
        [_mod("url_analysis", [_finding("URL-999", "Critical issue", Severity.CRITICAL)])],
        AnalysisStatus.COMPLETED,
    )
    assert res.risk_level == RiskLevel.CRITICAL
    assert res.assessment_status == AssessmentStatus.COMPLETE


def test_high_finding_produces_high_risk() -> None:
    res = assess_risk(
        [_mod("content_analysis", [_finding("CNT-005", "Credential request", Severity.HIGH)])],
        AnalysisStatus.COMPLETED,
    )
    assert res.risk_level == RiskLevel.HIGH
    assert "Credential request" in res.risk_reasons


def test_medium_findings_single_vs_two_categories() -> None:
    single = assess_risk(
        [
            _mod(
                "content_analysis",
                [
                    _finding("CNT-003", "Threat", Severity.MEDIUM),
                    _finding("CNT-006", "Financial", Severity.MEDIUM),
                ],
            )
        ],
        AnalysisStatus.COMPLETED,
    )
    assert single.risk_level == RiskLevel.MEDIUM

    two_cats = assess_risk(
        [
            _mod("content_analysis", [_finding("CNT-003", "Threat", Severity.MEDIUM)]),
            _mod("url_analysis", [_finding("URL-003", "IP URL", Severity.MEDIUM)]),
        ],
        AnalysisStatus.COMPLETED,
    )
    assert two_cats.risk_level == RiskLevel.HIGH
    assert set(two_cats.evidence_categories) == {"content", "url"}


def test_low_findings_single_vs_two_categories() -> None:
    single = assess_risk(
        [
            _mod(
                "header_analysis",
                [
                    _finding("HDR-003", "Return-Path mismatch", Severity.LOW),
                    _finding("HDR-006", "Long chain", Severity.LOW),
                ],
            )
        ],
        AnalysisStatus.COMPLETED,
    )
    assert single.risk_level == RiskLevel.LOW

    two_cats = assess_risk(
        [
            _mod("header_analysis", [_finding("HDR-003", "Return-Path mismatch", Severity.LOW)]),
            _mod("attachment_analysis", [_finding("ATT-006", "Archive", Severity.LOW)]),
        ],
        AnalysisStatus.COMPLETED,
    )
    assert two_cats.risk_level == RiskLevel.MEDIUM


def test_informational_only_and_zero_findings() -> None:
    info_only = assess_risk(
        [_mod("header_analysis", [_finding("HDR-008", "Auth unverified", Severity.INFO)])],
        AnalysisStatus.COMPLETED,
    )
    assert info_only.risk_level == RiskLevel.INFORMATIONAL

    zero = assess_risk([_mod("header_analysis", [])], AnalysisStatus.COMPLETED)
    assert zero.risk_level == RiskLevel.INFORMATIONAL
    assert zero.risk_reasons == ["No security findings detected."]


def test_partial_assessment_evaluates_available_findings_and_lists_failed_modules() -> None:
    f = _finding("CNT-005", "Credential request", Severity.HIGH)
    res = assess_risk(
        [
            _mod("content_analysis", [f]),
            _mod("url_analysis", failed=True),
        ],
        AnalysisStatus.PARTIAL,
    )
    assert res.assessment_status == AssessmentStatus.PARTIAL
    assert res.risk_level == RiskLevel.HIGH
    assert res.failed_modules == ["url_analysis"]
    assert any("partial" in r.lower() for r in res.risk_reasons)
    assert f.severity == Severity.HIGH


def test_all_modules_failing_produces_unavailable_assessment() -> None:
    res = assess_risk(
        [
            _mod("header_analysis", failed=True),
            _mod("content_analysis", failed=True),
            _mod("url_analysis", failed=True),
            _mod("attachment_analysis", failed=True),
        ],
        AnalysisStatus.FAILED,
    )
    assert res.assessment_status == AssessmentStatus.UNAVAILABLE
    assert res.risk_level is None
    assert len(res.failed_modules) == 4
