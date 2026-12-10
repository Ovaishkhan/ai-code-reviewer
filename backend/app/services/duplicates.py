"""Finds copy-pasted blocks of code across the uploaded files."""
import hashlib
import re

from .severity import Finding

WINDOW = 6  # a block must be at least this many meaningful lines to count
MAX_REPORTED = 20
_TRIVIAL = re.compile(r"^[\s{}()\[\];,]*$")


def _meaningful_lines(text: str) -> list[tuple[int, str]]:
    out = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        s = " ".join(line.split())
        if not s or _TRIVIAL.match(s) or s.startswith(("#", "//", "*", "/*", "import ", "from ", "package ")):
            continue
        out.append((lineno, s))
    return out


def find_duplicates(files: dict[str, str]) -> list[Finding]:
    """files: relative path -> text."""
    first_seen: dict[str, tuple[str, int]] = {}
    findings: list[Finding] = []
    for path, text in files.items():
        lines = _meaningful_lines(text)
        i = 0
        while i + WINDOW <= len(lines):
            block = "\n".join(s for _, s in lines[i : i + WINDOW])
            key = hashlib.sha1(block.encode()).hexdigest()
            lineno = lines[i][0]
            if key in first_seen and first_seen[key] != (path, lineno):
                orig_path, orig_line = first_seen[key]
                where = "earlier in this file" if orig_path == path else f"in {orig_path}"
                findings.append(
                    Finding(
                        file=path, line=lineno, category="quality", type="Duplicate code",
                        severity="Low", detected_by="duplicates", rule_id="DUPLICATE",
                        description=f"This block of {WINDOW}+ lines is the same as line {orig_line} {where}.",
                        fix_hint="Move the repeated logic into one shared function and call it from both places.",
                    )
                )
                if len(findings) >= MAX_REPORTED:
                    return findings
                i += WINDOW  # don't report every overlapping window of the same copy
                continue
            first_seen.setdefault(key, (path, lineno))
            i += 1
    return findings
