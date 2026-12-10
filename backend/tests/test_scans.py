import io
import zipfile

from conftest import SAMPLES, new_project, register, upload


def _types(report, file_suffix):
    return {v["type"] for v in report["vulnerabilities"] if v["file_name"].endswith(file_suffix)}


def test_unsupported_file_rejected(client):  # TC-06
    h = register(client)
    pid = new_project(client, h)
    r = upload(client, h, pid, [("notes.txt", b"hello")])
    assert r.status_code == 400
    assert "Unsupported" in r.json()["detail"]


def test_scan_detects_sample_vulnerabilities(client):  # TC-05, TC-08, TC-09
    h = register(client)
    pid = new_project(client, h)
    files = [(p.name, p.read_bytes()) for p in SAMPLES.iterdir() if p.is_file()]
    r = upload(client, h, pid, files)
    assert r.status_code == 202, r.text
    report_id = r.json()["report_id"]

    report = client.get(f"/api/reports/{report_id}", headers=h).json()
    assert report["status"] == "completed", report.get("error")
    assert report["ai_used"] is False
    assert report["risk_score"] > 0

    py, js, java = _types(report, ".py"), _types(report, ".js"), _types(report, ".java")
    assert {"SQL Injection", "Command Injection", "Weak Hash Algorithm", "Code Injection (eval)", "Hard-coded Secret"} <= py
    assert {"SQL Injection", "Cross-Site Scripting (XSS)", "Command Injection", "Weak Hash Algorithm",
            "Code Injection (eval)", "Hard-coded Secret", "Empty catch block"} <= js
    assert {"SQL Injection", "Cross-Site Scripting (XSS)", "Command Injection", "Weak Hash Algorithm",
            "Weak Encryption", "Insecure Deserialization", "Hard-coded Secret"} <= java

    sqli = [v for v in report["vulnerabilities"] if v["type"] == "SQL Injection"]
    assert all(v["severity"] == "Critical" for v in sqli)
    # Every finding has advice, with line numbers and a code snippet (TC-07 without AI).
    for v in report["vulnerabilities"]:
        assert v["line_no"] >= 1 and v["code_snippet"]
        assert v["suggestion"] is not None
    # Most serious first.
    assert report["vulnerabilities"][0]["severity"] == "Critical"


def test_zip_upload_skips_unsafe_paths(client):
    h = register(client)
    pid = new_project(client, h)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("src/app.js", "el.innerHTML = location.hash;\n")
        z.writestr("../evil.py", "print('x')\n")
        z.writestr("node_modules/lib/index.js", "eval(x)\n")
        z.writestr("README.md", "docs")
    r = upload(client, h, pid, [("project.zip", buf.getvalue())])
    assert r.status_code == 202, r.text
    report = client.get(f"/api/reports/{r.json()['report_id']}", headers=h).json()
    assert {v["file_name"] for v in report["vulnerabilities"]} == {"src/app.js"}
    assert report["file_count"] == 1


def test_pdf_report_and_history(client):  # TC-10
    h = register(client)
    pid = new_project(client, h)
    r = upload(client, h, pid, [("vulnerable.js", (SAMPLES / "vulnerable.js").read_bytes())])
    report_id = r.json()["report_id"]

    pdf = client.get(f"/api/reports/{report_id}/pdf", headers=h)
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF")

    hist = client.get(f"/api/projects/{pid}/history", headers=h).json()
    assert [i["report_id"] for i in hist] == [report_id]
    assert hist[0]["severity_counts"]["Critical"] >= 1


def test_users_cannot_see_each_others_reports(client):
    owner = register(client)
    pid = new_project(client, owner)
    report_id = upload(client, owner, pid, [("a.py", b"x = 1\n")]).json()["report_id"]
    other = register(client)
    assert client.get(f"/api/reports/{report_id}", headers=other).status_code == 404
    assert client.get(f"/api/projects/{pid}", headers=other).status_code == 404
    assert upload(client, other, pid, [("b.py", b"x = 1\n")]).status_code == 404
