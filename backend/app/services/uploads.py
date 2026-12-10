"""Saving uploaded source files and zip archives safely to disk.

Uploaded code is never executed; it is only read as text by the scanners.
"""
import io
import shutil
import uuid
import zipfile
from pathlib import Path, PurePosixPath

from fastapi import HTTPException, UploadFile

from ..config import get_settings

SUPPORTED_EXTENSIONS = {".py", ".js", ".jsx", ".ts", ".tsx", ".java"}
SKIP_DIRS = {"node_modules", ".git", "__pycache__", "venv", ".venv", "dist", "build", "target"}


class UploadResult:
    def __init__(self, folder: Path, files: list[str]):
        self.folder = folder
        self.files = files


def _safe_relative(name: str) -> PurePosixPath | None:
    """Return a safe relative path for an archive entry, or None to skip it."""
    path = PurePosixPath(name.replace("\\", "/"))
    if path.is_absolute() or not path.parts or any(p in ("", "..") or ":" in p for p in path.parts):
        return None
    if any(p in SKIP_DIRS for p in path.parts):
        return None
    return path


async def _read_limited(upload: UploadFile, limit: int) -> bytes:
    data = await upload.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, f"'{upload.filename}' is larger than {limit // (1024 * 1024)} MB.")
    return data


async def save_uploads(uploads: list[UploadFile]) -> UploadResult:
    settings = get_settings()
    limit = settings.max_upload_mb * 1024 * 1024
    if not uploads:
        raise HTTPException(400, "Please choose at least one file.")

    folder = settings.storage_dir / f"sub_{uuid.uuid4().hex}"
    folder.mkdir(parents=True, exist_ok=True)
    saved: list[str] = []
    total = 0

    def write(rel: PurePosixPath, data: bytes) -> None:
        nonlocal total
        total += len(data)
        if total > limit:
            raise HTTPException(413, f"Upload is larger than {settings.max_upload_mb} MB in total.")
        if len(saved) >= settings.max_files_per_submission:
            raise HTTPException(413, f"Too many files (limit {settings.max_files_per_submission}).")
        target = folder.joinpath(*rel.parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        saved.append(rel.as_posix())

    try:
        for upload in uploads:
            name = upload.filename or ""
            ext = PurePosixPath(name).suffix.lower()
            data = await _read_limited(upload, limit)
            if ext == ".zip":
                try:
                    archive = zipfile.ZipFile(io.BytesIO(data))
                except zipfile.BadZipFile:
                    raise HTTPException(400, f"'{name}' is not a valid zip file.")
                for info in archive.infolist():
                    rel = _safe_relative(info.filename)
                    if info.is_dir() or rel is None or rel.suffix.lower() not in SUPPORTED_EXTENSIONS:
                        continue
                    # Read at most limit+1 bytes: the size in the zip header can lie (zip bombs).
                    with archive.open(info) as member:
                        content = member.read(limit + 1)
                    if len(content) > limit:
                        raise HTTPException(413, f"'{rel}' inside the zip is too large.")
                    write(rel, content)
            elif ext in SUPPORTED_EXTENSIONS:
                write(PurePosixPath(PurePosixPath(name.replace("\\", "/")).name), data)
            else:
                allowed = ", ".join(sorted(SUPPORTED_EXTENSIONS | {".zip"}))
                raise HTTPException(400, f"Unsupported file type '{ext or name}'. Allowed: {allowed}.")

        if not saved:
            raise HTTPException(400, "No supported source files found (.py, .js, .ts, .java).")
    except BaseException:
        shutil.rmtree(folder, ignore_errors=True)
        raise

    return UploadResult(folder, saved)
