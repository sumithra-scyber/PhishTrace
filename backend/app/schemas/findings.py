from enum import StrEnum

from pydantic import BaseModel, Field


class Severity(StrEnum):
    """Standardized severity levels for individual security findings."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Finding(BaseModel):
    """Evidence-based security finding produced by an analysis module."""

    finding_id: str
    title: str
    description: str
    severity: Severity
    supporting_evidence: list[str] = Field(default_factory=list)
    source_location: str
    recommended_action: str
