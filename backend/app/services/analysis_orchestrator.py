import uuid
from collections.abc import Callable

from app.modules.attachment_analysis.analyzer import analyze_attachments
from app.modules.content_analysis.analyzer import analyze_content
from app.modules.header_analysis.analyzer import analyze_headers
from app.modules.risk_assessment.risk_assessment import assess_risk
from app.modules.url_analysis.analyzer import analyze_urls
from app.schemas.analysis import (
    AnalysisResult,
    AnalysisStatus,
    ModuleResult,
    ModuleStatus,
)
from app.schemas.email import ParsedEmail
from app.schemas.findings import Finding

AnalyzerFn = Callable[[ParsedEmail], list[Finding]]

_ANALYZERS: tuple[tuple[str, AnalyzerFn], ...] = (
    ("header_analysis", analyze_headers),
    ("content_analysis", analyze_content),
    ("url_analysis", analyze_urls),
    ("attachment_analysis", analyze_attachments),
)


def _run_module(name: str, analyzer: AnalyzerFn, parsed: ParsedEmail) -> ModuleResult:
    """Execute a single analyzer with exception isolation."""
    try:
        findings = analyzer(parsed)
        return ModuleResult(
            module_name=name,
            status=ModuleStatus.SUCCESS,
            findings_count=len(findings),
            findings=findings,
        )
    except Exception as exc:
        return ModuleResult(
            module_name=name,
            status=ModuleStatus.FAILED,
            findings_count=0,
            findings=[],
            error=f"{type(exc).__name__}: {exc}",
        )


def run_email_analysis(parsed: ParsedEmail) -> AnalysisResult:
    """Coordinate all independent analysis modules and aggregate their findings."""
    module_results: list[ModuleResult] = []
    all_findings: list[Finding] = []

    for name, analyzer in _ANALYZERS:
        result = _run_module(name, analyzer, parsed)
        module_results.append(result)
        if result.status == ModuleStatus.SUCCESS:
            all_findings.extend(result.findings)

    succeeded = sum(1 for r in module_results if r.status == ModuleStatus.SUCCESS)
    failed = sum(1 for r in module_results if r.status == ModuleStatus.FAILED)

    if failed == 0:
        overall_status = AnalysisStatus.COMPLETED
    elif succeeded == 0:
        overall_status = AnalysisStatus.FAILED
    else:
        overall_status = AnalysisStatus.PARTIAL

    risk_assessment = assess_risk(module_results, overall_status)

    return AnalysisResult(
        analysis_id=str(uuid.uuid4()),
        status=overall_status,
        total_findings=len(all_findings),
        module_results=module_results,
        findings=all_findings,
        risk_assessment=risk_assessment,
    )
