from sqlalchemy.orm import Session

from app.db.models.investigation import Investigation, InvestigationFinding
from app.schemas.analysis import AnalysisResult
from app.schemas.email import ParsedEmail


def save_investigation(
    db: Session,
    *,
    filename: str | None,
    parsed: ParsedEmail,
    result: AnalysisResult,
) -> Investigation:
    """Persist an Investigation and all its findings atomically."""
    risk = result.risk_assessment
    investigation = Investigation(
        id=result.analysis_id,
        filename=filename,
        sender=parsed.sender,
        recipients=list(parsed.recipients),
        subject=parsed.subject,
        email_date=parsed.date,
        analysis_status=result.status.value,
        risk_level=risk.risk_level.value if risk and risk.risk_level else None,
        assessment_status=risk.assessment_status.value if risk else None,
        total_findings=result.total_findings,
        created_at=result.executed_at,
        findings=[
            InvestigationFinding(
                finding_id=f.finding_id,
                title=f.title,
                description=f.description,
                severity=f.severity.value,
                supporting_evidence=list(f.supporting_evidence),
                source_location=f.source_location,
                recommended_action=f.recommended_action,
            )
            for f in result.findings
        ],
    )

    try:
        db.add(investigation)
        db.commit()
        db.refresh(investigation)
        return investigation
    except Exception:
        db.rollback()
        raise
