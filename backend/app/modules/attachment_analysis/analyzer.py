import re
from pathlib import Path

from app.schemas.email import AttachmentMetadata, ParsedEmail
from app.schemas.findings import Finding, Severity

LARGE_ATTACHMENT_THRESHOLD_BYTES = 5 * 1024 * 1024  # 5 MB

DANGEROUS_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs",
    ".vbe", ".js", ".jse", ".hta", ".msi", ".com", ".pif", ".lnk",
}

MACRO_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm"}

ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".iso", ".img"}

# Expected MIME prefixes/types for common extensions
_EXPECTED_MIMES: dict[str, tuple[str, ...]] = {
    ".pdf": ("application/pdf",),
    ".txt": ("text/plain",),
    ".csv": ("text/csv", "text/plain", "application/csv"),
    ".png": ("image/png",),
    ".jpg": ("image/jpeg",),
    ".jpeg": ("image/jpeg",),
    ".zip": ("application/zip", "application/x-zip-compressed"),
    ".exe": ("application/x-msdownload", "application/x-dosexec", "application/octet-stream"),
}

_EXCESSIVE_SPACES_RE = re.compile(r"\s{4,}")


def _get_extensions(filename: str | None) -> list[str]:
    if not filename:
        return []
    return [s.lower() for s in Path(filename.strip()).suffixes]


def check_dangerous_extension(att: AttachmentMetadata) -> list[Finding]:
    """Detect dangerous executable or script file extensions."""
    exts = _get_extensions(att.filename)
    if not exts or exts[-1] not in DANGEROUS_EXTENSIONS:
        return []

    return [
        Finding(
            finding_id="ATT-001",
            title="Dangerous executable or script attachment",
            description=f"Attachment '{att.filename}' has a high-risk extension ({exts[-1]}).",
            severity=Severity.HIGH,
            supporting_evidence=[
                f"Filename: {att.filename}",
                f"SHA-256: {att.sha256}",
            ],
            source_location=f"attachments[{att.filename}]",
            recommended_action="Do not open or execute this attachment; quarantine and inspect in a sandbox.",
        )
    ]


def check_double_extension(att: AttachmentMetadata) -> list[Finding]:
    """Detect double extensions such as invoice.pdf.exe."""
    exts = _get_extensions(att.filename)
    if len(exts) < 2:
        return []

    if exts[-1] in DANGEROUS_EXTENSIONS or exts[-1] in MACRO_EXTENSIONS:
        return [
            Finding(
                finding_id="ATT-002",
                title="Double file extension detected",
                description=(
                    f"Attachment '{att.filename}' uses multiple extensions ({''.join(exts)}), "
                    "a technique used to disguise executables as documents."
                ),
                severity=Severity.HIGH,
                supporting_evidence=[
                    f"Filename: {att.filename}",
                    f"Extensions: {''.join(exts)}",
                ],
                source_location=f"attachments[{att.filename}]",
                recommended_action="Treat as deceptive; do not open.",
            )
        ]
    return []


def check_mime_mismatch(att: AttachmentMetadata) -> list[Finding]:
    """Compare filename extension against declared MIME content type."""
    exts = _get_extensions(att.filename)
    if not exts:
        return []

    final_ext = exts[-1]
    expected = _EXPECTED_MIMES.get(final_ext)
    declared = att.content_type.lower().strip()

    if not expected or declared in expected:
        return []

    return [
        Finding(
            finding_id="ATT-003",
            title="Attachment MIME type mismatch",
            description=(
                f"Attachment '{att.filename}' declares MIME type '{declared}', "
                f"which does not match expected types for '{final_ext}'."
            ),
            severity=Severity.MEDIUM,
            supporting_evidence=[
                f"Filename: {att.filename}",
                f"Declared MIME: {declared}",
            ],
            source_location=f"attachments[{att.filename}]",
            recommended_action="Do not trust declared MIME types; verify actual file content safely.",
        )
    ]


def check_suspicious_filename(att: AttachmentMetadata) -> list[Finding]:
    """Detect misleading filename patterns such as RTLO or excessive whitespace padding."""
    if not att.filename:
        return []

    reasons: list[str] = []
    if "\u202e" in att.filename:
        reasons.append("Contains Right-to-Left Override (U+202E) character")
    if _EXCESSIVE_SPACES_RE.search(att.filename):
        reasons.append("Contains excessive whitespace padding")

    if not reasons:
        return []

    return [
        Finding(
            finding_id="ATT-004",
            title="Suspicious attachment filename pattern",
            description="The attachment filename contains obfuscation characters or excessive spacing.",
            severity=Severity.MEDIUM,
            supporting_evidence=reasons + [f"Filename: {att.filename!r}"],
            source_location=f"attachments[{att.filename}]",
            recommended_action="Inspect the true file extension carefully.",
        )
    ]


def check_macro_document(att: AttachmentMetadata) -> list[Finding]:
    """Identify macro-enabled Office document formats."""
    exts = _get_extensions(att.filename)
    if not exts or exts[-1] not in MACRO_EXTENSIONS:
        return []

    return [
        Finding(
            finding_id="ATT-005",
            title="Macro-enabled Office attachment",
            description=f"Attachment '{att.filename}' is a macro-enabled format ({exts[-1]}).",
            severity=Severity.MEDIUM,
            supporting_evidence=[
                f"Filename: {att.filename}",
                f"SHA-256: {att.sha256}",
            ],
            source_location=f"attachments[{att.filename}]",
            recommended_action="Do not enable macros if opened; inspect in an isolated environment.",
        )
    ]


def check_archive_attachment(att: AttachmentMetadata) -> list[Finding]:
    """Identify archive attachments without extracting their contents."""
    exts = _get_extensions(att.filename)
    if not exts or exts[-1] not in ARCHIVE_EXTENSIONS:
        return []

    return [
        Finding(
            finding_id="ATT-006",
            title="Archive attachment present",
            description=f"Attachment '{att.filename}' is an archive ({exts[-1]}), which can conceal executables.",
            severity=Severity.LOW,
            supporting_evidence=[
                f"Filename: {att.filename}",
                f"SHA-256: {att.sha256}",
            ],
            source_location=f"attachments[{att.filename}]",
            recommended_action="Inspect archive contents in a safe, non-executing environment.",
        )
    ]


def check_size_anomalies(
    att: AttachmentMetadata,
    large_threshold_bytes: int = LARGE_ATTACHMENT_THRESHOLD_BYTES,
) -> list[Finding]:
    """Detect empty or unusually large attachments."""
    loc = f"attachments[{att.filename or 'unnamed'}]"
    if att.size_bytes == 0:
        return [
            Finding(
                finding_id="ATT-007",
                title="Empty attachment detected",
                description="The attachment has a size of 0 bytes.",
                severity=Severity.LOW,
                supporting_evidence=[f"Filename: {att.filename}", "Size: 0 bytes"],
                source_location=loc,
                recommended_action="Verify whether the attachment was corrupted or stripped.",
            )
        ]

    if att.size_bytes > large_threshold_bytes:
        return [
            Finding(
                finding_id="ATT-007",
                title="Unusually large attachment",
                description=f"The attachment size ({att.size_bytes} bytes) exceeds {large_threshold_bytes} bytes.",
                severity=Severity.INFO,
                supporting_evidence=[f"Size: {att.size_bytes} bytes"],
                source_location=loc,
                recommended_action="Review attachment necessity before downloading.",
            )
        ]

    return []


def check_file_signature(
    att: AttachmentMetadata, raw_bytes: bytes | None = None
) -> list[Finding]:
    """Safely inspect magic bytes when raw attachment bytes are available."""
    if not raw_bytes or not att.filename:
        return []

    exts = _get_extensions(att.filename)
    final_ext = exts[-1] if exts else ""

    if raw_bytes.startswith(b"MZ") and final_ext not in (".exe", ".dll", ".scr", ".com"):
        return [
            Finding(
                finding_id="ATT-008",
                title="Executable file signature mismatch",
                description=f"Attachment '{att.filename}' starts with Windows PE ('MZ') magic bytes.",
                severity=Severity.HIGH,
                supporting_evidence=[f"Filename: {att.filename}", "Magic bytes: MZ"],
                source_location=f"attachments[{att.filename}]",
                recommended_action="Treat as a disguised executable; do not open.",
            )
        ]

    if raw_bytes.startswith(b"PK\x03\x04") and final_ext in (".pdf", ".txt", ".jpg", ".png"):
        return [
            Finding(
                finding_id="ATT-008",
                title="Archive file signature mismatch",
                description=f"Attachment '{att.filename}' has ZIP ('PK') magic bytes despite its extension.",
                severity=Severity.MEDIUM,
                supporting_evidence=[f"Filename: {att.filename}", "Magic bytes: PK\\x03\\x04"],
                source_location=f"attachments[{att.filename}]",
                recommended_action="Verify the true file format before opening.",
            )
        ]

    return []


def analyze_attachments(parsed: ParsedEmail) -> list[Finding]:
    """Run all static attachment checks on ParsedEmail.attachments."""
    findings: list[Finding] = []
    for att in parsed.attachments:
        findings.extend(check_dangerous_extension(att))
        findings.extend(check_double_extension(att))
        findings.extend(check_mime_mismatch(att))
        findings.extend(check_suspicious_filename(att))
        findings.extend(check_macro_document(att))
        findings.extend(check_archive_attachment(att))
        findings.extend(check_size_anomalies(att))
    return findings
