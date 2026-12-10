from dataclasses import dataclass

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]
_WEIGHTS = {"Critical": 25, "High": 10, "Medium": 4, "Low": 1}


def normalize(value: str | None, default: str = "Medium") -> str:
    if not value:
        return default
    v = value.strip().capitalize()
    return v if v in SEVERITY_ORDER else default


def rank(severity: str) -> int:
    return SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else len(SEVERITY_ORDER)


def risk_score(severities: list[str]) -> int:
    """0 = clean, 100 = very risky. One Critical issue alone gives 25."""
    return min(100, sum(_WEIGHTS.get(s, 0) for s in severities))


@dataclass
class Finding:
    file: str  # path relative to the submission folder, with forward slashes
    line: int
    category: str  # security | bug | quality
    type: str
    severity: str
    description: str
    detected_by: str  # bandit | rules | duplicates | ai
    rule_id: str | None = None
    cwe: str | None = None
    fix_hint: str | None = None  # rule-based advice, used when the AI isn't available
    # Filled in by the AI review:
    ai_explanation: str | None = None
    ai_fixed_code: str | None = None
    ai_confidence: float | None = None
