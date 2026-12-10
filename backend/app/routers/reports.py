from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import ScanReport, User
from ..schemas import ReportOut, ReportSummary, VulnerabilityOut
from ..security import get_current_user
from ..services.report_pdf import build_pdf
from ..services.severity import SEVERITY_ORDER

router = APIRouter(prefix="/api/reports", tags=["reports"])


def severity_counts(report: ScanReport) -> dict[str, int]:
    counts = {s: 0 for s in SEVERITY_ORDER}
    for v in report.vulnerabilities:
        counts[v.severity] = counts.get(v.severity, 0) + 1
    return counts


def get_owned_report(report_id: int, user: User, db: Session) -> ScanReport:
    report = db.get(ScanReport, report_id)
    if report is None:
        raise HTTPException(404, "Report not found.")
    owner_id = report.submission.project.user_id
    if owner_id != user.user_id and user.role != "admin":
        raise HTTPException(404, "Report not found.")
    return report


def sorted_vulns(report: ScanReport):
    rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    return sorted(report.vulnerabilities, key=lambda v: (rank.get(v.severity, 9), v.file_name, v.line_no))


@router.get("/{report_id}/status", response_model=ReportSummary)
def report_status(report_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return get_owned_report(report_id, user, db)


@router.get("/{report_id}", response_model=ReportOut)
def get_report(report_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    report = get_owned_report(report_id, user, db)
    sub = report.submission
    return ReportOut(
        **ReportSummary.model_validate(report).model_dump(),
        project_id=sub.project.project_id,
        project_name=sub.project.project_name,
        file_name=sub.file_name,
        file_count=sub.file_count,
        severity_counts=severity_counts(report),
        vulnerabilities=[VulnerabilityOut.model_validate(v) for v in sorted_vulns(report)],
    )


@router.get("/{report_id}/pdf")
def download_pdf(report_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    report = get_owned_report(report_id, user, db)
    if report.status != "completed":
        raise HTTPException(409, "The scan has not finished yet.")
    pdf = build_pdf(report, sorted_vulns(report), severity_counts(report))
    return Response(
        pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="audit-report-{report_id}.pdf"'},
    )
