"""The seven tables from the synopsis (section 4.1)."""
from datetime import datetime, timezone

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    user_id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(20), default="developer")  # developer | admin
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    projects: Mapped[list["Project"]] = relationship(back_populates="owner", cascade="all, delete-orphan")


class Project(Base):
    __tablename__ = "projects"

    project_id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.user_id"), index=True)
    project_name: Mapped[str] = mapped_column(String(150))
    language: Mapped[str | None] = mapped_column(String(50))
    repo_url: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    owner: Mapped[User] = relationship(back_populates="projects")
    submissions: Mapped[list["CodeSubmission"]] = relationship(
        back_populates="project", cascade="all, delete-orphan", order_by="CodeSubmission.submission_id.desc()"
    )


class CodeSubmission(Base):
    __tablename__ = "code_submissions"

    submission_id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.project_id"), index=True)
    file_name: Mapped[str] = mapped_column(String(255))  # what the user uploaded
    source_path: Mapped[str] = mapped_column(String(500))  # folder on disk
    file_count: Mapped[int] = mapped_column(Integer, default=0)
    submitted_on: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    project: Mapped[Project] = relationship(back_populates="submissions")
    reports: Mapped[list["ScanReport"]] = relationship(back_populates="submission", cascade="all, delete-orphan")


class ScanReport(Base):
    __tablename__ = "scan_reports"

    report_id: Mapped[int] = mapped_column(primary_key=True)
    submission_id: Mapped[int] = mapped_column(ForeignKey("code_submissions.submission_id"), index=True)
    status: Mapped[str] = mapped_column(String(20), default="pending")  # pending | running | completed | failed
    total_issues: Mapped[int] = mapped_column(Integer, default=0)
    risk_score: Mapped[int] = mapped_column(Integer, default=0)  # 0-100
    ai_used: Mapped[bool] = mapped_column(default=False)
    error: Mapped[str | None] = mapped_column(Text)
    generated_on: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    submission: Mapped[CodeSubmission] = relationship(back_populates="reports")
    vulnerabilities: Mapped[list["Vulnerability"]] = relationship(
        back_populates="report", cascade="all, delete-orphan"
    )


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    vuln_id: Mapped[int] = mapped_column(primary_key=True)
    report_id: Mapped[int] = mapped_column(ForeignKey("scan_reports.report_id"), index=True)
    category: Mapped[str] = mapped_column(String(20))  # security | bug | quality
    type: Mapped[str] = mapped_column(String(150))  # e.g. "SQL Injection"
    rule_id: Mapped[str | None] = mapped_column(String(50))
    cwe: Mapped[str | None] = mapped_column(String(20))
    severity: Mapped[str] = mapped_column(String(10))  # Critical | High | Medium | Low
    file_name: Mapped[str] = mapped_column(String(500))
    line_no: Mapped[int] = mapped_column(Integer)
    description: Mapped[str] = mapped_column(Text)
    code_snippet: Mapped[str] = mapped_column(Text, default="")  # a few lines around line_no
    snippet_start: Mapped[int] = mapped_column(Integer, default=1)
    detected_by: Mapped[str] = mapped_column(String(20))  # bandit | rules | duplicates | ai

    report: Mapped[ScanReport] = relationship(back_populates="vulnerabilities")
    suggestion: Mapped["AISuggestion | None"] = relationship(
        back_populates="vulnerability", cascade="all, delete-orphan", uselist=False
    )


class AISuggestion(Base):
    __tablename__ = "ai_suggestions"

    suggestion_id: Mapped[int] = mapped_column(primary_key=True)
    vuln_id: Mapped[int] = mapped_column(ForeignKey("vulnerabilities.vuln_id"), unique=True)
    explanation: Mapped[str] = mapped_column(Text)
    fixed_code: Mapped[str | None] = mapped_column(Text)
    confidence: Mapped[float | None] = mapped_column(Float)
    source: Mapped[str] = mapped_column(String(10), default="rule")  # ai | rule

    vulnerability: Mapped[Vulnerability] = relationship(back_populates="suggestion")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    log_id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.user_id"), index=True)
    action: Mapped[str] = mapped_column(String(255))
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
