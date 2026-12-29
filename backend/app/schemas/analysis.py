from datetime import datetime, timezone
from enum import StrEnum

from pydantic import BaseModel, Field

from app.schemas.findings import Finding
from app.schemas.risk import RiskAssessment


class ModuleStatus(StrEnum):
    """Execution status of an individual analysis module."""

    SUCCESS = "success"
    FAILED = "failed"


class AnalysisStatus(StrEnum):
    """Overall execution status across all analysis modules."""

    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"


class ModuleResult(BaseModel):
    """Execution outcome and findings for a single analysis module."""

    module_name: str
    status: ModuleStatus
    findings_count: int = 0
    findings: list[Finding] = Field(default_factory=list)
    error: str | None = None


class AnalysisResult(BaseModel):
    """Unified result produced by the analysis orchestration engine."""

    analysis_id: str
    status: AnalysisStatus
    total_findings: int = 0
    module_results: list[ModuleResult] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    risk_assessment: RiskAssessment | None = None
    executed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
