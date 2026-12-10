from fastapi import APIRouter, BackgroundTasks, Depends, File, HTTPException, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import CodeSubmission, Project, ScanReport, User
from ..schemas import HistoryItem, ProjectIn, ProjectOut, ReportSummary
from ..security import audit, get_current_user
from ..services.pipeline import run_scan
from ..services.uploads import save_uploads
from .reports import severity_counts

router = APIRouter(prefix="/api/projects", tags=["projects"])


def get_owned_project(project_id: int, user: User, db: Session) -> Project:
    project = db.get(Project, project_id)
    # Same 404 for "missing" and "not yours", so ids of other users' projects aren't revealed.
    if project is None or (project.user_id != user.user_id and user.role != "admin"):
        raise HTTPException(404, "Project not found.")
    return project


@router.get("", response_model=list[ProjectOut])
def list_projects(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return db.scalars(
        select(Project).where(Project.user_id == user.user_id).order_by(Project.project_id.desc())
    ).all()


@router.post("", response_model=ProjectOut, status_code=201)
def create_project(body: ProjectIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    project = Project(user_id=user.user_id, **body.model_dump())
    db.add(project)
    db.flush()
    audit(db, user.user_id, f"Created project #{project.project_id}")
    db.commit()
    return project


@router.get("/{project_id}", response_model=ProjectOut)
def get_project(project_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return get_owned_project(project_id, user, db)


@router.delete("/{project_id}", status_code=204)
def delete_project(project_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    project = get_owned_project(project_id, user, db)
    db.delete(project)
    audit(db, user.user_id, f"Deleted project #{project_id}")
    db.commit()


@router.post("/{project_id}/submissions", response_model=ReportSummary, status_code=202)
async def upload_and_scan(
    project_id: int,
    background: BackgroundTasks,
    files: list[UploadFile] = File(...),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Upload source files (or a .zip) and start a scan in the background."""
    project = get_owned_project(project_id, user, db)
    result = await save_uploads(files)

    names = [f.filename or "upload" for f in files]
    label = ", ".join(names[:3]) + (f" +{len(names) - 3} more" if len(names) > 3 else "")
    submission = CodeSubmission(
        project_id=project.project_id,
        file_name=(label or "upload")[:255],
        source_path=str(result.folder),
        file_count=len(result.files),
    )
    report = ScanReport(submission=submission, status="pending")
    db.add_all([submission, report])
    db.flush()
    audit(db, user.user_id, f"Uploaded {len(result.files)} file(s) to project #{project_id}, scan #{report.report_id}")
    db.commit()

    background.add_task(run_scan, report.report_id)
    return report


@router.get("/{project_id}/history", response_model=list[HistoryItem])
def history(project_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    project = get_owned_project(project_id, user, db)
    items = []
    for sub in project.submissions:
        for report in sub.reports:
            items.append(
                HistoryItem(
                    **ReportSummary.model_validate(report).model_dump(),
                    file_name=sub.file_name,
                    file_count=sub.file_count,
                    severity_counts=severity_counts(report),
                )
            )
    return sorted(items, key=lambda i: i.report_id, reverse=True)
