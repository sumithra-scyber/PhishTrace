from fastapi import APIRouter, File, HTTPException, UploadFile, status

from app.core.exceptions import EmailParsingError, EmailValidationError
from app.modules.ingestion.parser import parse_eml_bytes
from app.modules.ingestion.validator import read_and_validate_upload
from app.schemas.analysis import AnalysisResult
from app.services.analysis_orchestrator import run_email_analysis

router = APIRouter(prefix="/api/v1/investigations", tags=["investigations"])


@router.post("", response_model=AnalysisResult)
async def create_investigation(file: UploadFile = File(...)) -> AnalysisResult:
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
            return run_email_analysis(parsed)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="An internal error occurred while investigating the email.",
            ) from exc
    finally:
        await file.close()
