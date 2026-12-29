from pydantic import BaseModel, Field


class AttachmentMetadata(BaseModel):
    """Static metadata extracted from an email attachment without executing it."""

    filename: str | None = None
    content_type: str
    size_bytes: int
    sha256: str
    content_disposition: str | None = None


class EmailBody(BaseModel):
    """Plain text and HTML body parts extracted from an email."""

    plain_text: str | None = None
    html: str | None = None


class AuthenticationHeaders(BaseModel):
    """Raw authentication-related headers (unverified claims until analyzed)."""

    authentication_results: list[str] = Field(default_factory=list)
    received_spf: list[str] = Field(default_factory=list)
    dkim_signature: list[str] = Field(default_factory=list)


class ParsedEmail(BaseModel):
    """Structured representation of a parsed .eml file."""

    sender: str | None = None
    recipients: list[str] = Field(default_factory=list)
    subject: str | None = None
    date: str | None = None
    message_id: str | None = None
    reply_to: str | None = None
    return_path: str | None = None
    received_headers: list[str] = Field(default_factory=list)
    auth_headers: AuthenticationHeaders = Field(default_factory=AuthenticationHeaders)
    body: EmailBody = Field(default_factory=EmailBody)
    attachments: list[AttachmentMetadata] = Field(default_factory=list)
    raw_headers: dict[str, list[str]] = Field(default_factory=dict)
