import json

import pytest

from app.config import get_settings
from app.services import ai_review, llm
from app.services.duplicates import find_duplicates
from app.services.rules import scan_text
from conftest import SAMPLES, new_project, register, upload


@pytest.fixture
def fake_ai(monkeypatch):
    """Pretend an AI provider is configured and returns a fixed answer."""
    settings = get_settings()
    monkeypatch.setattr(settings, "llm_api_key", "fake-key")
    calls = []

    def fake_chat(messages, temperature=0.2):
        calls.append(messages)
        prompt = messages[-1]["content"]
        findings = [{"ref": "F1", "explanation": "AI says: user input reaches the SQL query.",
                     "fixed_code": "cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))",
                     "confidence": 0.9, "false_positive": False}] if "[F1]" in prompt else []
        extra = [{"line": 3, "category": "bug", "severity": "Medium", "title": "Division by zero",
                  "description": "len(numbers) can be 0.", "fixed_code": "if not numbers: return 0"}]
        return "```json\n" + json.dumps({"findings": findings, "additional_issues": extra}) + "\n```"

    monkeypatch.setattr(ai_review, "chat", fake_chat)
    return calls


def test_ai_suggestions_are_saved(client, fake_ai):
    h = register(client)
    pid = new_project(client, h)
    r = upload(client, h, pid, [("vulnerable_app.py", (SAMPLES / "vulnerable_app.py").read_bytes())])
    report = client.get(f"/api/reports/{r.json()['report_id']}", headers=h).json()

    assert report["status"] == "completed"
    assert report["ai_used"] is True
    assert len(fake_ai) == 1
    ai_suggestions = [v["suggestion"] for v in report["vulnerabilities"] if v["suggestion"]["source"] == "ai"]
    assert any("SQL query" in s["explanation"] and s["confidence"] == 0.9 for s in ai_suggestions)
    extra = [v for v in report["vulnerabilities"] if v["detected_by"] == "ai"]
    assert extra and extra[0]["type"] == "Division by zero" and extra[0]["category"] == "bug"


def test_ai_failure_falls_back_to_rules(client, monkeypatch):
    monkeypatch.setattr(get_settings(), "llm_api_key", "fake-key")

    def broken_chat(*a, **k):
        raise llm.LLMError("service down")

    monkeypatch.setattr(ai_review, "chat", broken_chat)
    h = register(client)
    pid = new_project(client, h)
    r = upload(client, h, pid, [("vulnerable.js", (SAMPLES / "vulnerable.js").read_bytes())])
    report = client.get(f"/api/reports/{r.json()['report_id']}", headers=h).json()
    assert report["status"] == "completed"
    assert report["ai_used"] is False
    assert all(v["suggestion"]["source"] == "rule" for v in report["vulnerabilities"])


def test_parse_json_variants():
    assert llm.parse_json('{"a": 1}') == {"a": 1}
    assert llm.parse_json('Sure!\n```json\n{"a": 2}\n```') == {"a": 2}
    with pytest.raises(llm.LLMError):
        llm.parse_json("no json here")


def test_rules_ignore_comments_and_comparisons():
    text = "// el.innerHTML = x;\nif (password == 'abcd') {}\nel.innerHTML = name;\n"
    found = scan_text("a.js", text, "javascript")
    assert [(f.type, f.line) for f in found] == [("Cross-Site Scripting (XSS)", 3)]


def test_duplicate_detection():
    block = "\n".join(f"total = total + values[{i}] * {i}" for i in range(8))
    found = find_duplicates({"a.py": block, "b.py": "x = 1\n" + block})
    assert len(found) == 1
    assert found[0].file == "b.py" and "a.py" in found[0].description
