from enum import StrEnum

from pydantic import BaseModel, Field


class RiskLevel(StrEnum):
    """Overall email risk level, separate from individual finding severity."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AssessmentStatus(StrEnum):
    """Completeness of the risk assessment based on module execution."""

    COMPLETE = "complete"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"


class RiskAssessment(BaseModel):
    """Deterministic, explainable risk assessment derived from module findings."""

    risk_level: RiskLevel | None = None
    assessment_status: AssessmentStatus
    risk_reasons: list[str] = Field(default_factory=list)
    evidence_categories: list[str] = Field(default_factory=list)
    failed_modules: list[str] = Field(default_factory=list)
