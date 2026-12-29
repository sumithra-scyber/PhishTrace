from app.schemas.analysis import AnalysisStatus, ModuleResult, ModuleStatus
from app.schemas.findings import Finding, Severity
from app.schemas.risk import AssessmentStatus, RiskAssessment, RiskLevel

MODULE_TO_CATEGORY: dict[str, str] = {
    "header_analysis": "header",
    "content_analysis": "content",
    "url_analysis": "url",
    "attachment_analysis": "attachment",
}

MULTI_CATEGORY_MEDIUM_THRESHOLD = 2
MULTI_CATEGORY_LOW_THRESHOLD = 2


def _map_assessment_status(overall_status: AnalysisStatus) -> AssessmentStatus:
    if overall_status == AnalysisStatus.COMPLETED:
        return AssessmentStatus.COMPLETE
    if overall_status == AnalysisStatus.PARTIAL:
        return AssessmentStatus.PARTIAL
    return AssessmentStatus.UNAVAILABLE


def assess_risk(
    module_results: list[ModuleResult],
    overall_status: AnalysisStatus,
) -> RiskAssessment:
    """Deterministically evaluate overall email risk from independent module results."""
    failed_modules = [
        r.module_name for r in module_results if r.status == ModuleStatus.FAILED
    ]
    assessment_status = _map_assessment_status(overall_status)

    if assessment_status == AssessmentStatus.UNAVAILABLE:
        return RiskAssessment(
            risk_level=None,
            assessment_status=AssessmentStatus.UNAVAILABLE,
            risk_reasons=[
                "Risk assessment unavailable because all analysis modules failed."
            ],
            evidence_categories=[],
            failed_modules=failed_modules,
        )

    categories_by_severity: dict[Severity, set[str]] = {sev: set() for sev in Severity}
    evidence_categories: list[str] = []
    collected: list[Finding] = []

    for result in module_results:
        if result.status != ModuleStatus.SUCCESS or not result.findings:
            continue
        category = MODULE_TO_CATEGORY.get(result.module_name, result.module_name)
        if category not in evidence_categories:
            evidence_categories.append(category)
        for finding in result.findings:
            categories_by_severity[finding.severity].add(category)
            collected.append(finding)

    if categories_by_severity[Severity.CRITICAL]:
        risk_level = RiskLevel.CRITICAL
    elif categories_by_severity[Severity.HIGH]:
        risk_level = RiskLevel.HIGH
    elif len(categories_by_severity[Severity.MEDIUM]) >= MULTI_CATEGORY_MEDIUM_THRESHOLD:
        risk_level = RiskLevel.HIGH
    elif categories_by_severity[Severity.MEDIUM]:
        risk_level = RiskLevel.MEDIUM
    elif len(categories_by_severity[Severity.LOW]) >= MULTI_CATEGORY_LOW_THRESHOLD:
        risk_level = RiskLevel.MEDIUM
    elif categories_by_severity[Severity.LOW]:
        risk_level = RiskLevel.LOW
    else:
        risk_level = RiskLevel.INFORMATIONAL

    risk_reasons: list[str] = []
    for finding in collected:
        if finding.severity != Severity.INFO or risk_level == RiskLevel.INFORMATIONAL:
            if finding.title not in risk_reasons:
                risk_reasons.append(finding.title)

    if not risk_reasons:
        risk_reasons.append("No security findings detected.")

    if assessment_status == AssessmentStatus.PARTIAL:
        risk_reasons.append(
            "Assessment is partial and based only on successfully completed modules."
        )

    return RiskAssessment(
        risk_level=risk_level,
        assessment_status=assessment_status,
        risk_reasons=risk_reasons,
        evidence_categories=evidence_categories,
        failed_modules=failed_modules,
    )
