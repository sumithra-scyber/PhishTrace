import re
from pathlib import Path

from fastapi import UploadFile

from app.core.config import settings
from app.core.exceptions import EmailValidationError

# RFC 5322 field-name: 1+ printable US-ASCII characters excluding ':'
_RFC5322_HEADER_RE = re.compile(rb"^[!-9;-~]+:[ \t]*.*$")
_DEFAULT_CHUNK_SIZE = 64 * 1024  # 64 KB


def _extract_header_block(content: bytes) -> bytes:
    """Return the header section before the first blank line (CRLFCRLF or LFLF)."""
    for sep in (b"\r\n\r\n", b"\n\n"):
        idx = content.find(sep)
        if idx != -1:
            return content[:idx]
    return content[:4096]


def validate_eml_filename(filename: str | None) -> None:
    """Validate that the uploaded filename is present and has a .eml extension."""
    if not filename or not filename.strip():
        raise EmailValidationError("Uploaded file must have a valid filename.")

    if Path(filename.strip()).suffix.lower() != ".eml":
        raise EmailValidationError("Only .eml files are supported.")


def validate_eml_content(content: bytes, max_size_bytes: int | None = None) -> None:
    """Validate raw .eml bytes for size, header null-bytes, and RFC 5322 header structure."""
    if not content:
        raise EmailValidationError("Uploaded .eml file is empty.")

    limit = max_size_bytes if max_size_bytes is not None else settings.max_upload_size_bytes
    if len(content) > limit:
        raise EmailValidationError(
            f"File size ({len(content)} bytes) exceeds maximum allowed ({limit} bytes)."
        )

    header_block = _extract_header_block(content)

    if b"\x00" in header_block:
        raise EmailValidationError("Email headers contain null bytes and are not valid.")

    lines = header_block.splitlines()
    has_valid_header = any(_RFC5322_HEADER_RE.match(line) for line in lines if line.strip())
    if not has_valid_header:
        raise EmailValidationError("File does not appear to contain valid RFC 5322 email headers.")


def validate_eml_upload(
    filename: str | None,
    content: bytes,
    max_size_bytes: int | None = None,
) -> None:
    """Validate an uploaded .eml file's filename and byte content."""
    validate_eml_filename(filename)
    validate_eml_content(content, max_size_bytes=max_size_bytes)


async def read_and_validate_upload(
    upload_file: UploadFile,
    max_size_bytes: int | None = None,
    chunk_size: int = _DEFAULT_CHUNK_SIZE,
) -> bytes:
    """Stream-read an UploadFile, enforcing size limits before full buffering."""
    validate_eml_filename(upload_file.filename)

    limit = max_size_bytes if max_size_bytes is not None else settings.max_upload_size_bytes
    chunks: list[bytes] = []
    total_bytes = 0

    while True:
        chunk = await upload_file.read(chunk_size)
        if not chunk:
            break
        total_bytes += len(chunk)
        if total_bytes > limit:
            raise EmailValidationError(
                f"File size exceeds maximum allowed ({limit} bytes)."
            )
        chunks.append(chunk)

    content = b"".join(chunks)
    validate_eml_content(content, max_size_bytes=limit)
    return content
