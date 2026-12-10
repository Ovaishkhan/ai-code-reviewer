"""AI review of one file: explains each finding, suggests fixed code, and looks
for extra logic bugs or inefficiencies the static scanners can't see."""
from .llm import chat, parse_json
from .severity import Finding, normalize

MAX_LINES_FULL = 400  # files longer than this are sent as excerpts around the findings
CONTEXT = 25

SYSTEM_PROMPT = """You are a senior software engineer doing a code review and security audit.
You receive one source file with numbered lines, and a list of issues that static analysis tools found in it.
Reply with ONE JSON object and nothing else, in exactly this shape:
{
  "findings": [
    {"ref": "F1",
     "explanation": "2-4 plain sentences: what is wrong, why it is dangerous, how an attacker or bug could exploit it",
     "fixed_code": "the corrected version of the affected lines only",
     "confidence": 0.0 to 1.0,
     "false_positive": true or false}
  ],
  "additional_issues": [
    {"line": 12, "category": "bug" | "security" | "quality",
     "severity": "Critical" | "High" | "Medium" | "Low",
     "title": "short name", "description": "1-3 sentences",
     "fixed_code": "the corrected lines"}
  ]
}
Rules:
- Include one entry in "findings" for every listed issue, using its ref.
- Set false_positive to true only if you are confident the code is actually safe.
- "additional_issues" is for real logic errors, security problems or clearly inefficient code that are NOT already listed. At most 5. Use [] if there are none. Do not report style nitpicks.
- Keep fixed_code short, in the same language, and ready to paste."""


def _numbered_excerpt(lines: list[str], findings: list[Finding]) -> str:
    if len(lines) <= MAX_LINES_FULL:
        keep = set(range(1, len(lines) + 1))
    else:
        keep = set(range(1, 101))
        for f in findings:
            keep.update(range(max(1, f.line - CONTEXT), min(len(lines), f.line + CONTEXT) + 1))
    out, prev = [], 0
    for n in sorted(keep):
        if n != prev + 1:
            out.append("   ...")
        out.append(f"{n:>4} | {lines[n - 1]}")
        prev = n
    return "\n".join(out)


def review_file(rel_path: str, language: str, text: str, findings: list[Finding]) -> list[Finding]:
    """Fills ai_* fields on `findings` in place and returns any additional issues found.
    Raises LLMError if the AI service fails."""
    lines = text.splitlines() or [""]
    refs = {f"F{i}": f for i, f in enumerate(findings, start=1)}
    issue_list = "\n".join(
        f"[{ref}] line {f.line}: {f.type} ({f.severity}) - {f.description}" for ref, f in refs.items()
    ) or "(none found by the tools - just look for real bugs or security problems)"

    user_prompt = (
        f"File: {rel_path}\nLanguage: {language}\n\n"
        f"Issues found by static analysis:\n{issue_list}\n\n"
        f"Source code:\n{_numbered_excerpt(lines, findings)}"
    )
    data = parse_json(chat([
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_prompt},
    ]))

    for item in data.get("findings") or []:
        if not isinstance(item, dict):
            continue
        f = refs.get(str(item.get("ref", "")).strip())
        if f is None:
            continue
        explanation = str(item.get("explanation") or "").strip()
        if item.get("false_positive") is True:
            explanation = "AI review: this is probably a false positive. " + explanation
            f.severity = "Low"
        f.ai_explanation = explanation or None
        f.ai_fixed_code = str(item.get("fixed_code") or "").strip() or None
        f.ai_confidence = _confidence(item.get("confidence"))

    extra: list[Finding] = []
    for item in (data.get("additional_issues") or [])[:5]:
        if not isinstance(item, dict):
            continue
        try:
            line = int(item.get("line"))
        except (TypeError, ValueError):
            continue
        if not 1 <= line <= len(lines):
            continue
        category = str(item.get("category", "bug")).lower()
        description = str(item.get("description") or "").strip()
        extra.append(
            Finding(
                file=rel_path, line=line,
                category=category if category in ("bug", "security", "quality") else "bug",
                type=str(item.get("title") or "Possible bug").strip()[:150],
                severity=normalize(item.get("severity"), "Medium"),
                description=description or "Found by AI review.",
                detected_by="ai", rule_id="AI",
                ai_explanation=description or None,
                ai_fixed_code=str(item.get("fixed_code") or "").strip() or None,
                ai_confidence=_confidence(item.get("confidence")),
            )
        )
    return extra


def _confidence(value) -> float | None:
    try:
        return max(0.0, min(1.0, float(value)))
    except (TypeError, ValueError):
        return None
