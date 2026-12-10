from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class RegisterIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    email: EmailStr
    password: str = Field(min_length=8, max_length=72)


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(max_length=72)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    user_id: int
    name: str
    email: str
    role: str
    created_at: datetime


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class ProjectIn(BaseModel):
    project_name: str = Field(min_length=1, max_length=150)
    language: str | None = Field(default=None, max_length=50)
    repo_url: str | None = Field(default=None, max_length=500)


class ProjectOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    project_id: int
    project_name: str
    language: str | None
    repo_url: str | None
    created_at: datetime


class SuggestionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    explanation: str
    fixed_code: str | None
    confidence: float | None
    source: str


class VulnerabilityOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    vuln_id: int
    category: str
    type: str
    rule_id: str | None
    cwe: str | None
    severity: str
    file_name: str
    line_no: int
    description: str
    code_snippet: str
    snippet_start: int
    detected_by: str
    suggestion: SuggestionOut | None


class ReportSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    report_id: int
    submission_id: int
    status: str
    total_issues: int
    risk_score: int
    ai_used: bool
    error: str | None
    generated_on: datetime


class HistoryItem(ReportSummary):
    file_name: str
    file_count: int
    severity_counts: dict[str, int]


class ReportOut(ReportSummary):
    project_id: int
    project_name: str
    file_name: str
    file_count: int
    severity_counts: dict[str, int]
    vulnerabilities: list[VulnerabilityOut]


class AuditLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    log_id: int
    user_id: int | None
    action: str
    timestamp: datetime
