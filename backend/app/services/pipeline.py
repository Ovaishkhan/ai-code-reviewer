"""One scan, start to finish:
static analysis (Bandit + pattern rules + duplicates) -> AI review -> severity -> saved report.
"""
import logging
from pathlib import Path

from ..config import get_settings
from ..database import SessionLocal
from ..models import AISuggestion, ScanReport, Vulnerability
from .ai_review import review_file
from .bandit_runner import run_bandit
from .duplicates import find_duplicates
from .llm import LLMAuthError, LLMError
from .rules import LANGUAGE_BY_EXT, scan_text
from .severity import Finding, rank, risk_score

log = logging.getLogger(__name__)
SNIPPET_CONTEXT = 3


def _load_files(folder: Path) -> dict[str, str]:
    files = {}
    for path in sorted(folder.rglob("*")):
        if path.is_file() and path.suffix.lower() in LANGUAGE_BY_EXT:
            files[path.relative_to(folder).as_posix()] = path.read_text(encoding="utf-8", errors="replace")
    return files


def _dedupe(findings: list[Finding]) -> list[Finding]:
    """Bandit and the pattern rules can report the same problem on the same line."""
    best: dict[tuple, Finding] = {}
    for f in findings:
        key = (f.file, f.line, f.type)
        if key not in best or rank(f.severity) < rank(best[key].severity):
            best[key] = f
    return list(best.values())


def analyze(files: dict[str, str], folder: Path) -> list[Finding]:
    findings: list[Finding] = []
    if any(p.endswith(".py") for p in files):
        findings += run_bandit(folder)
    for rel, text in files.items():
        findings += scan_text(rel, text, LANGUAGE_BY_EXT[Path(rel).suffix.lower()])
    findings += find_duplicates(files)
    return _dedupe(findings)


def ai_pass(files: dict[str, str], findings: list[Finding]) -> tuple[list[Finding], bool]:
    """Returns (extra findings from the AI, whether the AI was used successfully)."""
    settings = get_settings()
    if not settings.llm_enabled:
        return [], False

    by_file: dict[str, list[Finding]] = {}
    for f in findings:
        if f.detected_by != "duplicates":  # duplicates don't need an AI explanation
            by_file.setdefault(f.file, []).append(f)

    # Files with the most serious findings first, then the remaining files (for logic bugs).
    def priority(path: str):
        fs = by_file.get(path, [])
        return (min((rank(f.severity) for f in fs), default=9), -len(fs), path)

    order = sorted(files, key=priority)[: settings.llm_max_files]
    extra: list[Finding] = []
    used = False
    for path in order:
        try:
            language = LANGUAGE_BY_EXT[Path(path).suffix.lower()]
            extra += review_file(path, language, files[path], by_file.get(path, []))
            used = True
        except LLMAuthError as exc:
            log.warning("AI review stopped: %s", exc)
            break
        except LLMError as exc:
            log.warning("AI review of %s failed: %s", path, exc)
    return extra, used


def _snippet(text: str, line: int) -> tuple[str, int]:
    lines = text.splitlines()
    start = max(1, line - SNIPPET_CONTEXT)
    end = min(len(lines), line + SNIPPET_CONTEXT)
    return "\n".join(lines[start - 1 : end]), start


def run_scan(report_id: int) -> None:
    db = SessionLocal()
    try:
        report = db.get(ScanReport, report_id)
        if report is None:
            return
        report.status = "running"
        db.commit()

        folder = Path(report.submission.source_path)
        files = _load_files(folder)
        findings = analyze(files, folder)
        extra, ai_used = ai_pass(files, findings)
        findings = _dedupe(findings + extra)

        for f in findings:
            snippet, start = _snippet(files.get(f.file, ""), f.line)
            vuln = Vulnerability(
                category=f.category, type=f.type[:150], rule_id=f.rule_id, cwe=f.cwe,
                severity=f.severity, file_name=f.file, line_no=f.line, description=f.description,
                code_snippet=snippet, snippet_start=start, detected_by=f.detected_by,
            )
            if f.ai_explanation or f.ai_fixed_code:
                vuln.suggestion = AISuggestion(
                    explanation=f.ai_explanation or f.description,
                    fixed_code=f.ai_fixed_code, confidence=f.ai_confidence, source="ai",
                )
            elif f.fix_hint:
                vuln.suggestion = AISuggestion(
                    explanation=f.fix_hint,
                    fixed_code=None, confidence=None, source="rule",
                )
            report.vulnerabilities.append(vuln)

        report.total_issues = len(findings)
        report.risk_score = risk_score([f.severity for f in findings])
        report.ai_used = ai_used
        report.status = "completed"
        db.commit()
    except Exception as exc:  # the scan runs in the background, so record the failure
        log.exception("Scan %s failed", report_id)
        db.rollback()
        report = db.get(ScanReport, report_id)
        if report is not None:
            report.status = "failed"
            report.error = f"{type(exc).__name__}: {exc}"[:1000]
            db.commit()
    finally:
        db.close()
