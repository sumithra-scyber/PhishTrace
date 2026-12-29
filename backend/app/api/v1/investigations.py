from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from sqlalchemy.orm import Session

from app.core.exceptions import EmailParsingError, EmailValidationError
from app.db.dependencies import get_db
from app.db.repositories.indicator_repository import save_investigation_indicators
from app.db.repositories.investigation_repository import save_investigation
from app.modules.ingestion.parser import parse_eml_bytes
from app.modules.ingestion.validator import read_and_validate_upload
from app.modules.ioc_extraction.extractor import extract_indicators
from app.schemas.analysis import AnalysisResult
from app.services.analysis_orchestrator import run_email_analysis

router = APIRouter(prefix="/api/v1/investigations", tags=["investigations"])


@router.post("", response_model=AnalysisResult)
async def create_investigation(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
) -> AnalysisResult:
    """Investigate an uploaded .eml file and return structured analysis results."""
    try:
        try:
            raw_bytes = await read_and_validate_upload(file)
        except EmailValidationError as exc:
            message = str(exc)
            if "exceeds maximum allowed" in message.lower():
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail=message,
                ) from exc
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=message,
            ) from exc

        try:
            parsed = parse_eml_bytes(raw_bytes)
        except EmailParsingError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Unable to parse the uploaded .eml file.",
            ) from exc

        try:
            result = run_email_analysis(parsed)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="An internal error occurred while investigating the email.",
            ) from exc

        try:
            save_investigation(
                db,
                filename=file.filename,
                parsed=parsed,
                result=result,
            )
            indicators = extract_indicators(parsed)
            save_investigation_indicators(
                db,
                investigation_id=result.analysis_id,
                indicators=indicators,
                observed_at=result.executed_at,
            )
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="An internal error occurred while saving the investigation.",
            ) from exc

        return result
    finally:
        await file.close()
